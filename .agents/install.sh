#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
mkdir -p "$HOME/.local/opt" "$HOME/.local/bin" "$HOME/.gradle/init.d"

# Non-interactive shells read ~/.bashrc through BASH_ENV, and a stock ~/.bashrc returns early for them (its
# "case $- in ... return" guard). So the exports go above everything else in the file, once, under a marker
# line. Nothing in the file is removed: the guard has several spellings, and a pattern that deletes one of them
# deletes other lines of another.
bashrc="$HOME/.bashrc"
bashrc_marker='# oh-my-rasp cloud environment (.agents/install.sh)'
touch "$bashrc"
if ! grep -qxF "$bashrc_marker" "$bashrc"; then
  # The trailing x keeps the file's last newlines, which a command substitution drops.
  bashrc_rest="$(cat "$bashrc"; printf x)"
  {
    printf '%s\n' "$bashrc_marker"
    printf '%s\n' 'export GOTOOLCHAIN=auto'
    printf '%s\n' 'export GOPATH="$HOME/go"'
    printf '%s\n' 'export JAVA_HOME="$HOME/.local/jdks/temurin-25"'
    printf '%s\n' 'export PATH="$HOME/.local/bin:$JAVA_HOME/bin:$GOPATH/bin:$PATH"'
    printf '%s' "${bashrc_rest%x}"
  } > "$bashrc"
fi

arch="$(uname -m)"
case "$arch" in
  x86_64|amd64)
    node_arch="x64"
    temurin_arch="x64"
    ;;
  aarch64|arm64)
    node_arch="arm64"
    temurin_arch="aarch64"
    ;;
  *)
    echo "Unsupported architecture: $arch" >&2
    exit 1
    ;;
esac

# 1. Node.js (version pinned in console/Dockerfile)
node_version="$(awk '$1 == "FROM" && $2 ~ /^node:/ { sub(/^node:/, "", $2); sub(/-.*/, "", $2); print $2; exit }' "$repo_root/console/Dockerfile")"
node_dir="$HOME/.local/opt/node-v${node_version}-linux-${node_arch}"
if [ ! -x "$node_dir/bin/node" ]; then
  tmp_node="$(mktemp "/tmp/node-v${node_version}.XXXXXX.tar.xz")"
  curl -fsSL "https://nodejs.org/dist/v${node_version}/node-v${node_version}-linux-${node_arch}.tar.xz" -o "$tmp_node"
  tar -xJf "$tmp_node" -C "$HOME/.local/opt"
  rm -f "$tmp_node"
fi
ln -sfn "$node_dir/bin/node" "$HOME/.local/bin/node"
ln -sfn "$node_dir/bin/npm" "$HOME/.local/bin/npm"
ln -sfn "$node_dir/bin/npx" "$HOME/.local/bin/npx"

# 2. Gradle (version pinned in java-agent/Dockerfile, SHA-256 verified)
gradle_version="$(awk '$1 == "FROM" && $2 ~ /^gradle:/ { sub(/^gradle:/, "", $2); sub(/-.*/, "", $2); print $2; exit }' "$repo_root/java-agent/Dockerfile")"
gradle_dir="$HOME/.local/opt/gradle-${gradle_version}"
if [ ! -x "$gradle_dir/bin/gradle" ]; then
  gradle_url="https://services.gradle.org/distributions/gradle-${gradle_version}-bin.zip"
  tmp_gradle="$(mktemp "/tmp/gradle-${gradle_version}.XXXXXX.zip")"
  curl -fsSL "$gradle_url" -o "$tmp_gradle"
  gradle_sha256="$(curl -fsSL "${gradle_url}.sha256")"
  printf '%s  %s\n' "$gradle_sha256" "$tmp_gradle" | sha256sum -c -
  unzip -qo "$tmp_gradle" -d "$HOME/.local/opt"
  rm -f "$tmp_gradle"
fi
ln -sfn "$gradle_dir/bin/gradle" "$HOME/.local/bin/gradle"

# 3. Eclipse Temurin JDK 25
jdk25_root="$HOME/.local/jdks/temurin-25"
if [ ! -x "$jdk25_root/bin/javac" ]; then
  mkdir -p "$jdk25_root"
  tmp_jdk="$(mktemp /tmp/temurin-25.XXXXXX.tar.gz)"
  curl -fsSL "https://api.adoptium.net/v3/binary/latest/25/ga/linux/${temurin_arch}/jdk/hotspot/normal/eclipse" -o "$tmp_jdk"
  tar -xzf "$tmp_jdk" --strip-components=1 -C "$jdk25_root"
  rm -f "$tmp_jdk"
fi

# 4. Avoid Maven Central 429 rate limits on shared cloud egress IPs
mirror_init="$HOME/.gradle/init.d/maven-mirror.gradle"
if [ ! -f "$mirror_init" ]; then
  cat > "$mirror_init" <<'EOF'
def mirrorUrl = "https://maven-central.storage-download.googleapis.com/maven2"
def rewriteRepos = { RepositoryHandler repos ->
    repos.all { ArtifactRepository repo ->
        if (repo instanceof MavenArtifactRepository) {
            def url = repo.url.toString()
            if (url.startsWith("https://repo.maven.apache.org/maven2") || url.startsWith("https://repo1.maven.org/maven2")) {
                repo.setUrl(mirrorUrl)
            }
        }
    }
}

gradle.settingsEvaluated { settings ->
    rewriteRepos(settings.pluginManagement.repositories)
    rewriteRepos(settings.dependencyResolutionManagement.repositories)
    settings.pluginManagement.repositories.maven { url = mirrorUrl }
}

allprojects {
    buildscript {
        rewriteRepos(repositories)
        repositories.maven { url = mirrorUrl }
    }
    rewriteRepos(repositories)
}
EOF
fi

# 5. The same variables for the rest of this script (~/.bashrc has them from the top of this file)
export GOTOOLCHAIN=auto
export GOPATH="$HOME/go"
export JAVA_HOME="$jdk25_root"
export PATH="$HOME/.local/bin:$JAVA_HOME/bin:$GOPATH/bin:$PATH"

# 6. Pre-warm component dependencies
(cd "$repo_root/console" && npm ci --no-audit --no-fund)
(cd "$repo_root/api" && go mod download)
(cd "$repo_root/daemon" && cargo fetch --locked)
