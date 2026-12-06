# `guillotine-x86`

> **Note:** This EVM is built to pass 100% of the official Ethereum state tests (66,652 / 66,652 EEST `tests@v21.0.3`, Frontier through Osaka), but its primary purpose is as an experimental cross-language testbed to benchmark, cross-pollinate optimizations, and help improve the official Zig implementation ([`evmts/guillotine`](https://github.com/evmts/guillotine)). That said, it is MIT-licensed — feel free to fork and build on it!

Open-source **Raw x86-64 Assembly (hosted in Zig 0.17.1)** implementation of the **Guillotine EVM** interpreter.

*Status: bootstrapping — full implementation, 66,652-case EEST verification, canonical cross-EVM tracing, and Cloudflare benchmarks in progress.*
