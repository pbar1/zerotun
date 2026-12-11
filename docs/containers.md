# Containers

Git tags such as `v0.1.0` publish `ghcr.io/pbar1/zerotun:0.1.0` for Linux amd64
and arm64 under one multi-platform tag. Stable releases also update `latest`;
prereleases publish only their versioned tag.
The image uses distroless with glibc and runs as UID/GID 65532. It needs no shell,
system CA bundle or writable filesystem.

## Run

For example, on a Linux origin with certificates in `/etc/zerotun`:

```sh
version=X.Y.Z
docker run --rm --read-only --cap-drop ALL \
  --security-opt no-new-privileges \
  -v /etc/zerotun:/certs:ro "ghcr.io/pbar1/zerotun:$version" origin \
  --edge '<edge-public-ip>:9443' --server-name edge.example.com \
  --target-tcp '<target-ip>:<target-port>' --target-udp '<target-ip>:<target-port>' \
  --ca /certs/ca.pem --cert /certs/origin.pem --key /certs/origin.key \
  --peer-cert /certs/edge.pem
```

Replace `X.Y.Z` with an image version and `<edge-public-ip>` with your edge's IP.
Mounted private keys must be readable by UID/GID 65532.

## Image digests

Use an immutable manifest digest to pin an image for deployment. For example,
`docker buildx imagetools inspect ghcr.io/pbar1/zerotun:X.Y.Z` shows the index
digest and platform manifests for a version. The registry also stores
provenance and platform manifests referenced by the index.

## Build

```sh
docker build -t zerotun .
```

For both architectures:

```sh
docker buildx build --platform linux/amd64,linux/arm64 -t YOUR_IMAGE --push .
```

Builds use cargo-chef dependency layers, cached separately for each architecture.
