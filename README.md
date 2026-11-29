# security-ai-agent

An AI agent that protects our own machines. It watches files, programs and network traffic, inspects settings, code and dependencies, researches the latest security information on the web, defends actively, and attacks our own machines to find holes before others do.

## The frame (fixed; only the user changes it)

- **Models:** use existing models; do not build one.
- **Scope:** the user decides which machines are in scope. Watch, defend and attack only those machines.
- Never run heavy work on the machine you run on.

## Run the agent

The agent is a [Pi](https://github.com/earendil-works/pi) agent loop that inspects the machine it runs on. It can only read: it runs fixed inspection commands (some through `sudo -n`), reads text files except ones that may hold credentials, and records findings. What it reads is sent to the model provider.

Use Node.js 22 or later and pnpm.

```sh
pnpm install
pnpm run build
ANTHROPIC_API_KEY=... node dist/cli.js run --trace trace.jsonl
```

The default model is `anthropic/claude-opus-5-5`; choose another with `--model provider/model-id`. The command streams the agent's reply, then prints the outcome, the findings and the token cost. `node dist/cli.js --help` lists the options.

Run the tests with `pnpm test`.
