# Graph benchmarks

Synthetic graph from `bench_test.go`: 50,000 nodes and 181,959 edges.
Apple M4 Pro, Go 1.24.2, 25 December 2026.

| Operation | Time | Memory allocated |
|---|---|---|
| Build the graph | 140 ms | 116 MB |
| Clone | 15 ms | 35 MB |
| Search everything reachable, no match | 13 ms | 6 MB |
| Search with 9,999 paths returned | 25 ms | 27 MB |

```bash
go test -run '^$' -bench . -benchmem ./pkg/graph/
```
