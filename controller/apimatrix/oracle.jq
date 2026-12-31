def proper_4xx: .response.code >= 400 and .response.code < 500;
def accept_ok:
  .response.code == 201 and .get.code == 200 and (.get.body.spec == .request.spec);
def status_accept_ok:
  .response.code == 200 and .get.code == 200 and (.get.body.status == .request.status);
def transition_accept_ok:
  .response.code == 200 and .get.code == 200 and (.get.body.spec == .request.spec);
def unknown_field_ok:
  proper_4xx and ((.get.code == 404) or (.get.body == .before));
def scope_ok:
  .response.code != 201 and .response.code >= 400 and .response.code < 500;
def example_ok:
  .response.code == 201 and .get.code == 200 and (.get.body.spec == .request.spec);
def size_ok:
  .response.code == 200 and (.statusBytes // 0) > 0 and (.get.body.status != null);

. as $all
# The floor minor strips the status. prefix in status-subresource structured causes (measured
# minor difference). $floor is read from the run's own server control row, so stripped-form
# acceptance is exact per version, never permissive.
| ([ $all[] | select(.control == "server") | .response.body.gitVersion ] | first // "") as $version
| ($version | startswith("v1.30")) as $floor
| (
  # attribution_ok is the R4 contract: the rejection must carry structured field attribution
  # in details.causes (recorded in the row as .attributions), and at least one cause field
  # must be exactly equal to an expected path. Whole-message text is never consulted.
  # Missing details, empty causes or causes without a field all fail.
  def attribution_ok:
    (.attributions // []) as $got
    | (.expect // []) as $want
    | .family as $fam
    | ($got | length > 0)
      and any($got[]; . as $f |
        (($want | index($f)) != null)
        or ($floor and $fam == "status-reject" and ($f | startswith("status.") | not)
            and (($want | index("status." + $f)) != null)));

  def create_reject_ok:
    proper_4xx and attribution_ok and .get.code == 404;
  def status_reject_ok:
    proper_4xx and attribution_ok and (.get.body == .before);
  def immutability_ok:
    proper_4xx and attribution_ok and (.get.body == .before);

  def row_ok:
    if .family == "accept" then accept_ok
    elif .family == "create-reject" then create_reject_ok
    elif .family == "status-accept" then status_accept_ok
    elif .family == "status-reject" then status_reject_ok
    elif .family == "immutability" then immutability_ok
    elif .family == "transition-accept" then transition_accept_ok
    elif .family == "unknown-field" then unknown_field_ok
    elif .family == "scope" then scope_ok
    elif .family == "example" then example_ok
    elif .family == "size" then size_ok
    else false end;

  [ $all[] | select(type == "object" and has("family")) ] as $rows
  | [ $rows[] | select(row_ok | not) | {family, kind, defect, code: .response.code, attributions, expect, message: .response.body.message} ] as $fail
  | ($rows | group_by(.family) | map({family: .[0].family, total: length, failed: ([.[] | select(row_ok | not)] | length)})) as $cells
  | {cases: ($rows | length), pass: (($rows | length) - ($fail | length)), failures: ($fail | length), cells: $cells,
     failureDetails: $fail,
     statusBytes: ([ $all[] | select(.family == "size") | .statusBytes ] | first // 0),
     controls: {
       server: ([ $all[] | select(.control == "server") | .response.body.gitVersion ] | length == 1),
       installs: ([ $all[] | select(.control == "install" and .response.code == 201) ] | length == 7),
       activated: any($all[]; .control == "activation" and .bound and .response.code == 403
         and (.response.body.message | tostring | contains("lifecycle-api-strict.validation.kimera.dev"))),
       activationRejected: ([ $all[] | select(.control == "activation" and .bound) ] | length >= 1),
       adminSubject: any($all[]; .control == "admin-subject" and .response.code == 403),
       rbacStatusNoCreate: any($all[]; .control == "rbac-status-create" and .response.code == 403
         and (.response.body.message | tostring | contains("cannot create"))
         and ((.response.body.message | tostring | contains("fieldValidation=Strict")) | not)),
       rbacOrdinaryNoStatus: any($all[]; .control == "rbac-ordinary-status" and .response.code == 403
         and (.response.body.message | tostring | contains("cannot update"))
         and ((.response.body.message | tostring | contains("fieldValidation=Strict")) | not)),
       unbound: any($all[]; .control == "unbind" and .response.code == 200),
       unboundAccepted: any($all[]; .control == "binding-removed" and .response.code == 201),
       unboundPruned: ([ $all[] | select(.control == "binding-removed") | .get.body.spec | has("undeclared") | not ] | first // false),
       acceptKinds: ([ $rows[] | select(.family == "accept") | .kind ] | unique | length),
       exampleCount: ([ $rows[] | select(.family == "example") ] | length),
       # R4 negative control: the fabricated row carries wrong attribution on purpose. The
       # oracle proves its own attribution matching is real by judging that row not-ok.
       wrongAttributionDetected: ([ $all[] | select(.control == "wrong-attribution") | .row | select(create_reject_ok) ] | length == 0)
         and ([ $all[] | select(.control == "wrong-attribution") ] | length == 1)
     }}
  | ., (.failures == 0 and (.controls.activated and .controls.adminSubject and .controls.unbound
      and .controls.unboundAccepted and .controls.unboundPruned and .controls.server and .controls.installs
      and .controls.rbacStatusNoCreate and .controls.rbacOrdinaryNoStatus
      and .controls.wrongAttributionDetected
      and (.controls.acceptKinds == 7) and (.controls.exampleCount == 13)))
)
