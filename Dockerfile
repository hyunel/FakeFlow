FROM alpine:3.21 AS builder

ARG VERSION=dev

RUN apk add --no-cache \
    build-base \
    linux-headers \
    libnetfilter_queue-dev \
    libnfnetlink-dev \
    libmnl-dev

WORKDIR /src
COPY Makefile ./
COPY include ./include
COPY src ./src

RUN make -j"$(nproc)" CFLAGS="-Werror" VERSION="${VERSION}"

FROM alpine:3.21

RUN apk add --no-cache \
    iptables \
    ip6tables \
    nftables \
    libnetfilter_queue \
    libnfnetlink \
    libmnl

COPY --from=builder /src/build/fakeflow /usr/local/bin/fakeflow

ENTRYPOINT ["/usr/local/bin/fakeflow"]
CMD ["-c", "/etc/fakeflow/config.jsonc"]
