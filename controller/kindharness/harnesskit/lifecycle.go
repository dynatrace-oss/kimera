package harnesskit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const clusterLabel = "io.x-k8s.kind.cluster"

// DeleteReport records one verified deletion attempt.
type DeleteReport struct {
	Errors  []string `json:"errors"`
	Residue []string `json:"residue"`
}

// DeleteCluster deletes through kind, falls back to label removal, then verifies absence.
func (t Tools) DeleteCluster(ctx context.Context, name, kubeconfig string) DeleteReport {
	report := DeleteReport{Errors: []string{}, Residue: []string{}}
	note := func(err error) {
		if err != nil {
			report.Errors = append(report.Errors, err.Error())
		}
	}
	_, err := t.Run(ctx, nil, t.Kind, "delete", "cluster", "--name", name, "--kubeconfig", kubeconfig)
	note(err)
	ids, err := t.DockerOut(ctx, "ps", "-aq", "--filter", "label="+clusterLabel+"="+name)
	note(err)
	for _, id := range ids {
		_, err := t.DockerOut(ctx, "rm", "-f", "-v", id)
		note(err)
	}
	networks, err := t.networks(ctx, name)
	note(err)
	if slices.Contains(networks, name) {
		_, err := t.DockerOut(ctx, "network", "rm", name)
		note(err)
	}
	residue, err := t.Residue(ctx, name)
	note(err)
	report.Residue = residue
	return report
}

func (t Tools) networks(ctx context.Context, name string) ([]string, error) {
	return t.DockerOut(ctx, "network", "ls", "--filter", "name=^"+name+"$", "--format", "{{.Name}}")
}

// Residue lists the cluster, containers and network still present for one name; a failed
// probe is itself residue because absence was not proven.
func (t Tools) Residue(ctx context.Context, name string) ([]string, error) {
	residue := []string{}
	var errs []error
	out, err := t.Run(ctx, nil, t.Kind, "get", "clusters")
	if err != nil {
		errs = append(errs, err)
		residue = append(residue, "unverified cluster "+name)
	} else if slices.Contains(lines(out), name) {
		residue = append(residue, "cluster "+name)
	}
	ids, err := t.DockerOut(ctx, "ps", "-aq", "--filter", "label="+clusterLabel+"="+name)
	if err != nil {
		errs = append(errs, err)
		residue = append(residue, "unverified containers "+name)
	}
	for _, id := range ids {
		residue = append(residue, "container "+id)
	}
	networks, err := t.networks(ctx, name)
	if err != nil {
		errs = append(errs, err)
		residue = append(residue, "unverified network "+name)
	} else if slices.Contains(networks, name) {
		residue = append(residue, "network "+name)
	}
	return residue, errors.Join(errs...)
}

// ClusterAges maps every kind-labelled cluster to its newest container creation time;
// harness networks without containers are reported with their own creation time.
func (t Tools) ClusterAges(ctx context.Context) (map[string]time.Time, error) {
	ages := map[string]time.Time{}
	rows, err := t.DockerOut(ctx, "ps", "-a", "--filter", "label="+clusterLabel, "--format", "{{.Label \""+clusterLabel+"\"}}|{{.ID}}")
	if err != nil {
		return nil, err
	}
	record := func(name string, args ...string) error {
		out, err := t.DockerOut(ctx, args...)
		if err != nil {
			return err
		}
		created, err := time.Parse(time.RFC3339Nano, strings.Join(out, ""))
		if err != nil {
			return fmt.Errorf("parse creation time of %s: %w", name, err)
		}
		if created.After(ages[name]) {
			ages[name] = created
		}
		return nil
	}
	for _, row := range rows {
		name, id, _ := strings.Cut(row, "|")
		if err := record(name, "inspect", "--format", "{{.Created}}", id); err != nil {
			return nil, err
		}
	}
	networks, err := t.DockerOut(ctx, "network", "ls", "--filter", "name=^"+ClusterPrefix, "--format", "{{.Name}}")
	if err != nil {
		return nil, err
	}
	for _, name := range networks {
		if _, ok := ages[name]; ok {
			continue
		}
		out, err := t.DockerOut(ctx, "network", "inspect", "--format", "{{json .Created}}", name)
		if err != nil {
			return nil, err
		}
		created, err := time.Parse(time.RFC3339Nano, strings.Trim(strings.Join(out, ""), `"`))
		if err != nil {
			return nil, fmt.Errorf("parse creation time of network %s: %w", name, err)
		}
		ages[name] = created
	}
	return ages, nil
}

// SweepCandidates returns harness clusters older than ttl, or all of them.
func SweepCandidates(ages map[string]time.Time, now time.Time, ttl time.Duration, all bool) []string {
	out := []string{}
	for name, created := range ages {
		if clusterName.MatchString(name) && (all || now.Sub(created) > ttl) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}
