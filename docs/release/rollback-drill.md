# Rollback drill

The rollback drill checks that the pre-operator release still passes its baseline tests.
It uses the annotated tag `rollback/pre-operator-release`, which points at the v0.4.5 commit.
The drill runs in a temporary worktree. It does not change your checkout.

## Command

Print the tag, its commit and the steps. This step creates nothing:

```bash
bash tools/rollback-drill.sh --plan
```

Run the drill:

```bash
bash tools/rollback-drill.sh
```

The drill adds a worktree at the tag. It overlays `tests/baseline` from `rollback/cli-baseline`,
then runs `uv sync` and `uv run pytest tests/baseline`. It removes the worktree on exit,
including after a failure.

Set `ROLLBACK_DRILL_DIR` to choose the parent directory of the worktree:

```bash
ROLLBACK_DRILL_DIR=/path/to/scratch bash tools/rollback-drill.sh
```

Without it, the worktree goes under the system temporary directory.

## Expected output

`--plan` prints three lines and the step list:

```text
Tag: rollback/pre-operator-release
Commit: 535a0c758ff8f92be9459a78d7a895ec1ff2e43b
Steps:
1. Add a temporary worktree at rollback/pre-operator-release ...
```

A passing drill ends with the pytest summary, then:

```text
Rollback drill passed against rollback/pre-operator-release
```

The exit status is `0`.

## Reading a failure

The script stops at the first failing step. The exit status is the status of that step.

| Output | Cause | Action |
| --- | --- | --- |
| `Missing tag rollback/pre-operator-release` | The tag is not in this clone. | Fetch the tags, then run again. |
| `fatal: ... worktree add` | The temporary path is not usable. | Check `ROLLBACK_DRILL_DIR` permissions. |
| `ERROR: ... ImportError` during collection | The baseline overlay does not match the tag. | Check the overlay source is `rollback/cli-baseline`. |
| `FAILED tests/baseline/...` | The release behaves differently from the frozen baseline. | Treat it as a rollback defect. Record the test name. |
| `uv` errors during `uv sync` | Dependency resolution failed. | Check network access and rerun. |

An ImportError at collection means no test ran. Current `tests/baseline` does not import at
the rollback commit, so the overlay must use the frozen fixtures. Do not overlay the current
baseline.
