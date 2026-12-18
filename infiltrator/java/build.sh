#!/bin/sh
# Build the Fumbo Java infiltrator agent. Needs a JDK (javac + jar).
# The Fumbo build sandbox has no JDK, so this is untested there.
set -eu
cd "$(dirname "$0")"
if ! command -v javac >/dev/null 2>&1; then
  echo "javac not found. Install a free JDK (for example Temurin) first."
  exit 1
fi
mkdir -p build/classes
javac -d build/classes src/dev/fumbo/infiltrator/FumboInfiltrator.java
cat > build/manifest.mf <<'MF'
Manifest-Version: 1.0
Premain-Class: dev.fumbo.infiltrator.FumboInfiltrator
Agent-Class: dev.fumbo.infiltrator.FumboInfiltrator
Can-Redefine-Classes: true
Can-Retransform-Classes: true
MF
jar cfm build/fumbo-infiltrator.jar build/manifest.mf -C build/classes .
echo "built build/fumbo-infiltrator.jar"
echo "run: java -javaagent:build/fumbo-infiltrator.jar=oast=http://127.0.0.1:18080/TOKEN/infiltrator -jar your-test-app.jar"
