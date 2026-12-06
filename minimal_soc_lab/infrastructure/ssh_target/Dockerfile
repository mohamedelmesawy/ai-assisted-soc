FROM alpine:3.22
RUN apk add --no-cache openssh-server openssh-client \
    && adduser -D -s /bin/false lab-operator
COPY sshd_config /etc/ssh/sshd_config
COPY start.sh /usr/local/bin/start-target
RUN sed -i 's/\r$//' /usr/local/bin/start-target /etc/ssh/sshd_config
ENTRYPOINT ["/bin/sh", "/usr/local/bin/start-target"]
