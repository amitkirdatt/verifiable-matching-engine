# results/

Machine-written output from `vme-bench run`, via `scripts/bench.sh`. Any results table in `docs/` is generated
from a file here, never typed by hand:
`docs/benchmarks.md` comes from `vme-bench report results`.

Each CSV starts with `#` lines naming the command, date (UTC), toolchain
version, machine, workload and signature-check threads that produced it,
then a header row and one row per measurement. Latencies are integer
nanoseconds.

- `apply_latency.csv`: `Engine::apply` per input kind and outcome
- `apply_split.csv`: `Engine::check` and `Engine::apply_checked` per
  input kind and outcome
- `signature.csv`: `verify_strict` on each signed order's message
- `commit.csv`: `Checkpoint` and the commit root against state size
- `throughput.csv`: replay and `vme-verify` checks, inputs per second
