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
set -eu
cd "$(dirname "$0")/.."
./gradlew --no-daemon --write-verification-metadata sha256 \
    build installDist distZip compileChutneyJava
echo "Wrote gradle/verification-metadata.xml"
