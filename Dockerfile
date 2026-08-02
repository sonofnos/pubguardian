FROM dart:stable AS build

WORKDIR /app
COPY pubspec.yaml pubspec.lock ./
RUN dart pub get

COPY . .
RUN dart compile exe bin/pubguardian.dart -o /app/pubguardian

FROM alpine:3.20
RUN apk add --no-cache ca-certificates
COPY --from=build /app/pubguardian /usr/local/bin/pubguardian
ENTRYPOINT ["pubguardian"]
