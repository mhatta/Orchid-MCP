#!/bin/sh
# Write gradle/verification-metadata.xml: the SHA-256 of every dependency
# and plugin the build resolves, so that Gradle refuses an artifact that
# differs from the one recorded (C15).  Run it after changing a version in
# build.gradle, look at the diff, and commit the file:
#
#   tools/update-verification-metadata.sh
#   git diff gradle/verification-metadata.xml
#
# It resolves the main, test and chutney classpaths (the chutney check needs
# JDK 21, which the toolchain finds or downloads).  Never run it with
# -PuseMavenLocal or -PorchidDir: the file must record what Maven Central
# serves.
#
# It runs with a Gradle home of its own, empty, so that every file the build
# needs is downloaded and recorded.  With the usual ~/.gradle, Gradle does
# not fetch what it already has, and what it does not fetch it does not
# record: a parent POM (jackson-dataformats-text, behind jackson-dataformat-
# yaml) was left out that way, and every CI job, which starts empty, then
# failed verification.
set -eu
cd "$(dirname "$0")/.."
home=$(mktemp -d)
trap 'rm -rf "$home"' EXIT
GRADLE_USER_HOME="$home" ./gradlew --no-daemon --write-verification-metadata sha256 \
    build installDist distZip compileChutneyJava
# Check it as CI will: another empty Gradle home, nothing written
rm -rf "$home" && home=$(mktemp -d)
GRADLE_USER_HOME="$home" ./gradlew --no-daemon build installDist distZip compileChutneyJava
echo "Wrote gradle/verification-metadata.xml, and a build from nothing passed with it"
