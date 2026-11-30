FROM rust:1.95-alpine AS builder
RUN apk add --no-cache musl-dev pkgconfig openssl-dev openssl-libs-static
WORKDIR /app
COPY . .
RUN mkdir -p static && cargo build --release

FROM alpine:3.19
RUN apk add --no-cache ca-certificates openssl
WORKDIR /app
COPY --from=builder /app/target/release/saywhatuwant ./
COPY --from=builder /app/templates ./templates
COPY --from=builder /app/static ./static
COPY --from=builder /app/migrations ./migrations
EXPOSE 3000
CMD ["./saywhatuwant"]