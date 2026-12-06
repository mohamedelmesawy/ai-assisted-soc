#!/bin/sh
set -eu
umask 077
mkdir -p /run/sshd /var/lib/lab-ssh /var/log/target-ssh
touch /var/log/target-ssh/auth.log
if [ ! -f /var/lib/lab-ssh/host_key ]; then
    ssh-keygen -q -t ed25519 -N '' -f /var/lib/lab-ssh/host_key
fi
if [ ! -f /var/lib/lab-ssh/authorized_keys ]; then
    ssh-keygen -q -t ed25519 -N '' -f /var/lib/lab-ssh/operator_key
    cp /var/lib/lab-ssh/operator_key.pub /var/lib/lab-ssh/authorized_keys
    chmod 644 /var/lib/lab-ssh/authorized_keys
fi
# Unlock the account for key login. An operator sets a separate password for a manual exercise.
printf 'lab-operator:%s\n' "$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')" | chpasswd
chmod 755 /var/lib/lab-ssh
syslogd -O /var/log/target-ssh/auth.log -s 1024 -b 3
case "${LAB_SSH_PASSWORD_EXERCISE:-0}" in
    0) exec /usr/sbin/sshd -D -f /etc/ssh/sshd_config ;;
    1) exec /usr/sbin/sshd -D -f /etc/ssh/sshd_config -o PasswordAuthentication=yes -o AuthenticationMethods=any ;;
    *) echo 'LAB_SSH_PASSWORD_EXERCISE must be 0 or 1.' >&2; exit 1 ;;
esac
