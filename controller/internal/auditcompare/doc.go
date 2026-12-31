// Package auditcompare is the audit-log comparator: it classifies apiserver audit
// events of the Kimera identities against the permission matrix, the negative-expectation
// ledger and the admission inventory. It is offline: callers supply all cluster input.
package auditcompare
