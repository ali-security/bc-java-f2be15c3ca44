#!/bin/bash
# Seal Travis test leg for bc-java 1.80. Usage: ci/seal-travis-test.sh <leg>
#
# Upstream's ci/test.sh runs Gradle on OpenJDK 21 with BC_JDK8/11/17/21 set, so the
# prov test8/test11/test15/test21 legs run on their own JDKs. Travis has no such JDKs and
# its openjdk8 cannot run this build (prov compiles a release-21 source set), so this
# script downloads Temurin builds and the bc-test-data vectors (tag r1rv80) and runs one
# slice of the suite per Travis job, because the whole suite does not fit one 50-minute job.
set -uo pipefail
set -f   # keep test-name globs such as org.bouncycastle.pqc.* away from the shell

LEG="${1:?usage: $0 <leg>}"
cd "$(dirname "$0")/.." || exit 1
ROOT="$PWD"

fetch_jdk() { # $1 = dir name, $2 = Adoptium release name (URL-encoded)
    local dir="$HOME/$1"
    if [ ! -x "$dir/bin/java" ]; then
        mkdir -p "$dir"
        curl -fsSL --retry 5 \
            "https://api.adoptium.net/v3/binary/version/$2/linux/x64/jdk/hotspot/normal/eclipse" \
            | tar -xz -C "$dir" --strip-components=1 || exit 1
    fi
    echo "$dir"
}

export JAVA_HOME="$(fetch_jdk temurin21 'jdk-21.0.5%2B11')"
export BC_JDK21="$JAVA_HOME"
case "$LEG" in prov*)
    # Only the prov test8/test11/test15 tasks run on these JDKs.
    export BC_JDK8="$(fetch_jdk temurin8 'jdk8u432-b06')"
    export BC_JDK11="$(fetch_jdk temurin11 'jdk-11.0.25%2B9')"
    export BC_JDK17="$(fetch_jdk temurin17 'jdk-17.0.13%2B11')"
    ;;
esac
export PATH="$JAVA_HOME/bin:$PATH"
java -version

# TestResourceFinder walks up from the test JVM's working directory looking for a
# directory named bc-test-data, so it sits next to the checkout.
DATA="$ROOT/../bc-test-data"
if [ ! -d "$DATA/pkix" ]; then
    mkdir -p "$DATA"
    curl -fsSL --retry 5 https://codeload.github.com/bcgit/bc-test-data/tar.gz/refs/tags/r1rv80 \
        | tar -xz -C "$DATA" --strip-components=1 || exit 1
fi

case "$LEG" in
    # pqc.crypto.test.AllTests alone runs ~30 min, so it gets a leg of its own; every other
    # core suite (including the pqc lms/legacy/math suites) runs in core-other.
    core-other) TASKS=(:core:test -PexcludeTests=org.bouncycastle.pqc.crypto.test.*) ;;
    core-pqc)   TASKS=(:core:test --tests 'org.bouncycastle.pqc.crypto.test.*') ;;
    # test11 pulls :prov:test and test8 in through jacocoTestReport (finalizedBy -> dependsOn
    # test), so each prov leg excludes the other leg's tasks explicitly.
    prov)       TASKS=(:prov:test :prov:test8 -x :prov:test11 -x :prov:test15 -x :prov:test21) ;;
    prov-mrjar) TASKS=(:prov:test11 :prov:test15 :prov:test21 -x :prov:test -x :prov:test8) ;;
    util-pkix-pg) TASKS=(:util:test :pkix:test :pg:test) ;;
    *) echo "unknown leg $LEG" >&2; exit 2 ;;
esac

rm -f build/seal-test-summary.txt

# Travis kills a job after 10 minutes without output; single JUnit3 suites run longer.
( while true; do sleep 300; echo "[seal keepalive $(date +%H:%M:%S)]"; done ) &
KEEPALIVE=$!

./gradlew --no-daemon --console=plain -s --init-script ci/seal-init.gradle "${TASKS[@]}" 2>&1 \
    | tee "$HOME/seal-test.log"
STATUS=$?
kill "$KEEPALIVE" 2>/dev/null

echo "================ SEAL TEST SUMMARY ($LEG) ================"
if [ -f build/seal-test-summary.txt ]; then
    cat build/seal-test-summary.txt
else
    echo "no SEAL TEST SUMMARY lines were written"
fi
echo "Gradle exit status: $STATUS"
exit "$STATUS"
