# Fumbo Infiltrator agents

Infiltrator-style agents for blind bug classes. When a payload reaches
a dangerous sink inside a test application you own (SQL execution,
OS command, file access), the agent reports the event to your Fumbo
OAST server. You see the callback in the OAST tab even when the HTTP
response shows nothing.

Authorized use only. Run these in applications you own or are
explicitly allowed to test. They only send event names and truncated
sink arguments to the OAST URL you configure.

## Java

Source: `java/src/dev/fumbo/infiltrator/FumboInfiltrator.java`
Build (needs a free JDK): `java/build.sh`
Run:

```sh
java -javaagent:fumbo-infiltrator.jar=oast=http://127.0.0.1:18080/TOKEN/infiltrator -jar your-test-app.jar
```

Mint TOKEN with `fumbo oast token`, run listeners with
`fumbo serve --oast-http 127.0.0.1:18080` or `fumbo oast serve`.

Status v0.7.0: compile-tested with Temurin JDK 21 (free) and run
against a local Java lab. The callback itself was blocked by the
build sandbox TCP policy for Java processes (direct socket test
refused with a sandbox notice), so end-to-end callback recording
still needs one run on a normal machine. The OAST HTTP listener
was fixed to read full requests for Java clients. Config via
-javaagent:...=oast=URL, -Dfumbo.oast.url=URL or FUMBO_OAST_URL.
The reporting helpers
(`onSql`, `onCommand`, `onFileAccess`) are real; full bytecode
instrumentation of JDBC, ProcessBuilder and File needs an ASM-style
transformer, which is not bundled. Wire the helpers from your test
harness or fork.

## .NET

Source and guidance: `dotnet/FumboInfiltrator.cs`
Set `FUMBO_OAST_URL`, call `Report`/`OnSql`/`OnCommand`/`OnFileAccess`
from DiagnosticListener hooks, Harmony patches, a startup hook
(`DOTNET_STARTUP_HOOKS`), or directly in test code.

Honest status: no .NET SDK in the build sandbox, so this is guidance
plus source, NOT compile-tested there.

## Reading callbacks

- `sql-execution` with your probe text: blind SQLi reached the query.
- `command-execution`: command injection reached a shell/process.
- `file-access` with a traversal path: the app opened your file.
- Stack frames in the detail show which code path fired.
