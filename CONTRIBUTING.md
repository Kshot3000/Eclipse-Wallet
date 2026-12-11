# Contributing to Eclipse Wallet

Thanks for helping with this open-source Cardano / Midnight / Bitcoin wallet.

## Issues and pull requests

- Open an issue first for bugs and larger changes, with steps to reproduce
  and the network involved (e.g. Cardano Preview, Midnight Preview).
- Keep pull requests focused: one change, with a clear description of what
  it does and how you tested it.
- Run the test suite before submitting and make sure it passes:
  see `tests/` (`tests/run_tests.mjs` and `tests/smoke_extension.mjs`).
  Add tests for new behavior where practical.

## Safety rules

- **Testnet first.** Develop and test on Cardano Preview/Preprod, Midnight
  Preview/Preprod, or Bitcoin Testnet — never test with mainnet funds.
- **No secrets in issues or PRs.** Never include seed phrases, private keys,
  passwords, API keys, or tokens. Use only public, clearly labelled test
  vectors.
- **No mainnet funds** should be sent, requested, or required by any change.
- This is wallet software: changes to key derivation, signing, storage, or
  transaction building need extra care and test vectors to back them up.

## License

By contributing, you agree that your contributions are licensed under the
Apache License 2.0 (see `LICENSE`). Vendored third-party components keep
their own licenses (see `NOTICE`).
