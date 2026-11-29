# Isolated toolbox the mod-reviewer agents use to unpack, decompile and grep
# untrusted Minecraft mod jars. The agent runs it with no network, a read-only
# root filesystem and every Linux capability dropped (see mc-mod-reviewer.yaml).
#
#   docker build -t mcscan:latest scanner
#
# The mod's code is never executed: the JVM here only runs the decompiler and javap.
FROM eclipse-temurin:25-jdk-noble

RUN apt-get update \
 && apt-get install -y --no-install-recommends unzip ripgrep file binutils ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*

ARG VINEFLOWER_VERSION=1.12.0
ARG VINEFLOWER_SHA256=1dfcfe974395734fa467ce620661c7623d05ba83670de0529b1fbd63ff548b9d
RUN mkdir -p /opt/mcscan \
 && curl -fsSL -o /opt/mcscan/vineflower.jar \
      "https://repo1.maven.org/maven2/org/vineflower/vineflower/${VINEFLOWER_VERSION}/vineflower-${VINEFLOWER_VERSION}.jar" \
 && echo "${VINEFLOWER_SHA256}  /opt/mcscan/vineflower.jar" | sha256sum -c - \
 && apt-get purge -y curl && apt-get autoremove -y

COPY mcscan.sh patterns.tsv /opt/mcscan/
RUN sed -i 's/\r$//' /opt/mcscan/mcscan.sh /opt/mcscan/patterns.tsv \
 && chmod 0755 /opt/mcscan/mcscan.sh

ENV HOME=/tmp
USER 10001:10001
WORKDIR /work
ENTRYPOINT ["/opt/mcscan/mcscan.sh"]
