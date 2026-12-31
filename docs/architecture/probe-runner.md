# Probe runner: wire protocol and execution path

Status: experimental and unreleased. Describes `probeproto`, `probeexec` and the runner in
`controller/internal/runexec`, as checked on 2026-12-31.

## Context

A probe runs as a Kubernetes Job. The controller sends one request in an environment variable and
reads one response from the container termination message. `probeproto` holds the wire contract.
`probeexec` holds the rule that an image must be digest-pinned and verified before any run.

## Wire protocol

The only accepted version is `kimera-probe/v1` (`protocol.go:6`). Messages are canonical JSON in the
RFC 8785 form (`codec.go:89-96`). Trailing data fails (`codec.go:83-84`).

Size limits:

- Request: 2048 bytes at most (`protocol.go:10`, `codec.go:199`).
- Response: 3072 bytes at most (`protocol.go:11`, `codec.go:270`).
- `deadline_ms` must equal 10000 (`protocol.go:12`, `codec.go:220`).

### Request

A request has six members and no others: `version`, `probe`, `operation_id`,
`invocation_digest`, `deadline_ms` and `params` (`codec.go:55`, `codec.go:112-116`).

The probe names are `capabilities`, `file_boundary`, `http`, `processes` and `tcp`
(`protocol.go:18-22`). The `http` and `tcp` probes run the `connectivity` binary. The other three
run the binary of the same name (`protocol.go:55-64`).

Each probe accepts only its own params:

- `tcp`: `host`, `port`.
- `http`: `host`, `path`, `port`.
- `file_boundary`: `boundary`, one of nine closed values (`codec.go:33`, `codec.go:240`).
- `capabilities` and `processes`: an empty object (`codec.go:241-243`).

Field limits:

- `host`: lowercase hostname, 253 characters at most (`codec.go:25`, `codec.go:39`, `codec.go:62`).
- `path`: starts with `/`, 256 characters at most, no `.` or `..` segment (`codec.go:26-27`,
  `codec.go:40`, `codec.go:65`).
- `port`: 1 to 65535 (`codec.go:41-42`).
- `operation_id`: lowercase UUID form (`codec.go:23`).
- `invocation_digest`: 64 lowercase hex characters (`codec.go:24`, `codec.go:219`).

### Response

Every response has `version`, `binary`, `outcome` and `request_sha256` (`codec.go:56`). The
`outcome` is `completed` or `rejected` (`protocol.go:35-36`).

A rejected response carries `error.code`, one of nine closed values (`protocol.go:44-52`,
`codec.go:34`). A completed response carries `probe` and `result`, and the `result` shape depends on
the probe (`codec.go:313-360`):

- `tcp`: `attempts` from 1 to 100, and `connect` from a closed set of six values (`codec.go:35`,
  `codec.go:44`).
- `http`: `attempts` and `connect`. `response` exists only when `connect` is `connected`. `status`
  (100 to 599) exists only when `response` is `received` (`codec.go:322-336`).
- `file_boundary`: `path_result`, one of `absent`, `denied`, `permitted` or `unknown`
  (`codec.go:59`, `codec.go:340`).
- `capabilities`: three 16-character hex capability masks, a boolean `no_new_privs`, `seccomp`
  (`disabled`, `filter` or `strict`) and `uid` (`codec.go:60`, `codec.go:341-350`).
- `processes`: `pid` from 1 to 4194304 and `visible_processes` from 1 to 100000 (`codec.go:47-50`,
  `codec.go:353-356`).

`DecodeResponse` binds a response to the request bytes (`codec.go:249-266`):

- `request_sha256` must equal the SHA-256 of the request bytes.
- `binary` must match the probe in the request. A `probe_mismatch` rejection is exempt.
- A completed response must name the probe in the request.

## Execution path

`probeexec.Execute` checks four conditions in this order before it calls the runner, and a failed
check returns before any Job exists (`runner.go:20-35`, `proberunner.go:43-45`):

1. A verifier is configured (`ErrNilVerifier`).
2. A runner is configured.
3. The image matches `^[^@\s]+@sha256:[0-9a-f]{64}$` (`verifier.go:16`, `ErrTagOnlyImage`).
4. The verifier accepts the image (`ErrVerificationFailed`).

`JobProbeRunner` runs one probe as a Job (`controller/internal/runexec/proberunner.go`):

- It rejects a request payload above 2048 bytes (`proberunner.go:51`).
- It reads the probe name and rejects an unknown probe (`proberunner.go:54-62`).
- It sets the image, the entrypoint and the `KIMERA_PROBE_REQUEST` variable to the request bytes
  (`proberunner.go:65-67`).
- It creates the Job, then polls the run pods until container `runner` terminates
  (`proberunner.go:68-76`, `proberunner.go:87-108`).
- An empty termination message fails with `ErrProbeUnavailable` (`proberunner.go:102-104`).
- A message that fails `DecodeResponse` fails with `ErrProbeUnavailable` (`proberunner.go:80-82`).

`ProbePodHandler.Execute` maps the outcome to a fact (`controller/operations/handlers/probe_pod.go`):

- A verifier or image configuration error returns an error (`probe_pod.go:75-78`).
- A runner error, a decode error, a rejected response or an unexpected result type records fact
  state `error` (`probe_pod.go:79`, `probe_pod.go:83`, `probe_pod.go:87`).
- A completed response records fact `path_result` as observed, with the path result value only
  (`probe_pod.go:90`).

The handler builds only the `file_boundary` request from the `boundary` argument, and an unknown
boundary fails before any pod exists (`probe_pod.go:34-51`).

## Entrypoint

The probe image ships one fixed path, `/kimera-probe` (`sandbox/profile.go:26`,
`proberunner.go:25-26`). The runner sets that path as the job container `Command`
(`jobrunner.go:97`, `sandbox/profile.go:39-41`). The `Command` overrides the image entrypoint. An
entrypoint name outside the closed table fails validation (`sandbox/profile.go:51-52`).

## Privileged boundary operation

`privileged_boundary_probe` is implemented but unregistered.

- The operation type constant and `ProbePodHandler` exist (`probe_pod.go:17`, `probe_pod.go:24-91`).
- `handlers.Table()` lists five operation types, not this one (`register.go:18-50`).
- Only tests call `NewProbePodHandler` (`probe_pod_test.go:58`, `probe_pod_test.go:145`).
- `registry.v1.json` has no entry with this name.
