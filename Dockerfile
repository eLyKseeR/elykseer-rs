
FROM ubuntu:24.04

ARG TARGETARCH
ARG APP1=lxr_backup
ARG APP2=lxr_restore
ARG APP3=lxr_keyring

# the keyring of the meta data is handled by gpg
RUN apt-get update \
 && apt-get install -y --no-install-recommends gnupg \
 && rm -rf /var/lib/apt/lists/*

COPY dist/${TARGETARCH}/${APP1} /usr/local/bin/${APP1}
COPY dist/${TARGETARCH}/${APP2} /usr/local/bin/${APP2}
COPY dist/${TARGETARCH}/${APP3} /usr/local/bin/${APP3}

RUN chmod +x /usr/local/bin/${APP1} /usr/local/bin/${APP2} /usr/local/bin/${APP3}

ENTRYPOINT ["/usr/local/bin/lxr_backup"]
