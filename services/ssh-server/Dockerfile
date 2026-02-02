FROM alpine:3.18

# Install OpenSSH
RUN apk add --no-cache openssh openssh-server

# Create SSH host keys
RUN ssh-keygen -A

# Create test user for brute force testing
RUN adduser -D -s /bin/sh testuser && \
    echo "testuser:testpass123" | chpasswd

# Create additional users for testing
RUN adduser -D -s /bin/sh admin && \
    echo "admin:admin123" | chpasswd

# Configure SSH
RUN mkdir -p /var/run/sshd

# Custom SSH configuration
COPY sshd_config /etc/ssh/sshd_config

# Expose SSH port
EXPOSE 22

# Start SSH daemon
CMD ["/usr/sbin/sshd", "-D", "-e"]
