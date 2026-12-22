# Copyright Lu Heng (卢恒), heng.lu
# SPDX-License-Identifier: Apache-2.0
FROM golang:1.26.0 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
RUN CGO_ENABLED=0 go build -trimpath -buildvcs=false -ldflags='-s -w -buildid=' -o /runningcode ./cmd/runningcode

# The program, the sample days and the public keys: enough to work without a network.
FROM scratch
COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build /runningcode /runningcode
COPY LICENSE NOTICE OPERATORS WITNESSES /
COPY statements /statements
COPY sample /sample
LABEL org.opencontainers.image.title="Running-Code Primacy: a running prototype" \
      org.opencontainers.image.authors="Lu Heng (卢恒), heng.lu" \
      org.opencontainers.image.url="https://heng.lu/running-code-primary-the-patch-needed-to-preserve-the-internet-original-design/" \
      org.opencontainers.image.licenses="Apache-2.0"
ENTRYPOINT ["/runningcode"]
CMD ["sample", "-signers", "/OPERATORS"]
