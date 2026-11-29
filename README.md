# security-ai-agent

An AI agent that protects our own machines. It watches files, programs and network traffic, inspects settings, code and dependencies, researches the latest security information on the web, defends actively, and attacks our own machines to find holes before others do.

## The frame (fixed; only the user changes it)

- **Models:** use existing models; do not build one.
- **Scope:** the user decides which machines are in scope. Watch, defend and attack only those machines.
- Never run heavy work on the machine you run on.

## Run the agent

The agent is a [Pi](https://github.com/earendil-works/pi) agent loop that inspects the machine it runs on. It only reads. It runs fixed inspection commands, some of them through `sudo -n`. It reads regular text files under `/etc` and `/usr/lib/systemd`, except files whose names suggest credentials, and only the first 256 KiB of each. It records what it finds. The agent sends everything it reads to the model provider, after replacing secret values such as passwords, tokens and private keys with `[redacted]`.

Use Node.js 22 or later and pnpm.

```sh
pnpm install
pnpm run build
ANTHROPIC_API_KEY=... node dist/cli.js run --trace ~/.local/state/security-ai-agent/trace.jsonl
```

The default model is `anthropic/claude-opus-5-5`. To use another model, pass `--model provider/model-id`. The command streams the agent's reply. It then prints the outcome, the findings, and the token cost. It exits with 0 when the agent finished, 1 on an error, 2 at the turn limit, 3 at the time limit, and 130 when interrupted. Run `node dist/cli.js --help` to list the options. The trace holds everything the agent read, so keep it outside the repository.

Run the tests with `pnpm test`.
