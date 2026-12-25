# Store benchmarks

A graph of 50,000 nodes and 182,000 edges. Apple M4 Pro, Go 1.24.2,
modernc.org/sqlite 1.46.1, 25 December 2026.

| Operation | Time | Memory allocated |
|---|---|---|
| Save | 450 ms | 131 MB |
| Load | 210 ms | 152 MB |

```bash
go test -run '^$' -bench . -benchmem ./pkg/store/
```
