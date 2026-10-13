FROM eclipse-mosquitto:2.0.18
RUN apk add --no-cache inotify-tools
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
