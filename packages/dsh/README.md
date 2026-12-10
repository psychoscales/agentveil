# @psychoscales/agentveil-dsh

Open-source (MIT) DeepSeek Harness bundle for `@psychoscales/agentveil`:

- Redacts outbound model requests per session and restores `__AV_KIND_N__` placeholders in streamed responses.
- Enforces layered Tool Privacy Guard hooks (`tools/pre-execute` & `tools/post-execute`) for vault protection, image-read user confirmation, outbound tool-image scrubbing, exit-code side-channel detection, and optional contextual model review (`Tool Review`).
- Manage settings from the composer Redact button or `/agentveil guard on|off`.

```sh
dsh plugin --profile <profile> add @psychoscales/agentveil-dsh
```

Shared settings live in `~/.agentveil/config.json`. See the [repository](https://github.com/psychoscales/agentveil) for full documentation.
