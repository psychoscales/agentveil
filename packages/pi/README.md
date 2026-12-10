# @psychoscales/agentveil-pi

Open-source (MIT) [pi](https://pi.dev) extension for `@psychoscales/agentveil`:

- Redacts everything sent to untrusted models (agent turns, compaction and branch summaries) and restores placeholders before tools run.
- Enforces Tool Privacy Guard checks in `tool_call`, `tool_result`, and `before_provider_request` (vault blocking, forged placeholder blocking, interactive image confirmation, exit-code anomaly breaker, script inspection, and `/redaction guard on|off`).

```sh
pi install npm:@psychoscales/agentveil-pi
```

Configure trusted/detection models in `~/.agentveil/config.json`. Run `/redaction` to inspect status. See the [repository](https://github.com/psychoscales/agentveil) for full documentation.
