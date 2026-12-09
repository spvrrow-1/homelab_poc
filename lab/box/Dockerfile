# Zugangsbox fürs Lab: Kali-Basis + wenige Standardpakete aus dem Kali-Repo. Klein halten.
FROM kalilinux/kali-rolling
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      openssh-server nmap curl python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/* /usr/share/doc/* /usr/share/man/* \
 && rm -f /etc/ssh/ssh_host_* \
 && usermod -p '*' root \
 && mkdir -p /run/sshd /root/work
COPY sshd_config /etc/ssh/sshd_config
COPY entrypoint.sh /entrypoint.sh
WORKDIR /root/work
EXPOSE 22
ENTRYPOINT ["/bin/sh", "/entrypoint.sh"]
