FROM golang:1.22 AS build

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

ARG CHART_SYNC_REF=d1816bcc180cbeca03f552a09cdd5ea86fb2dd77
WORKDIR /src/chart-sync
RUN git clone https://github.com/devtron-labs/chart-sync.git . \
    && git checkout ${CHART_SYNC_REF}

COPY oci-chart-sync/oci-chart-tags.patch /tmp/oci-chart-tags.patch
RUN git apply /tmp/oci-chart-tags.patch \
    && go test ./pkg -run TestFilterOCIChartVersionTags -count=1 \
    && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o chart-sync .

FROM ubuntu:22.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -ms /bin/bash devtron

COPY --from=build /src/chart-sync/chart-sync /chart-sync
RUN chown devtron:devtron /chart-sync
USER devtron

ENTRYPOINT ["/chart-sync"]
