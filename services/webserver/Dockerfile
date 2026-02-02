FROM httpd:2.4-alpine

# Install additional tools for testing
RUN apk add --no-cache curl

# Copy custom HTML content
COPY html/ /usr/local/apache2/htdocs/

# Enable server status module for monitoring
RUN echo "LoadModule status_module modules/mod_status.so" >> /usr/local/apache2/conf/httpd.conf && \
    echo "<Location /server-status>" >> /usr/local/apache2/conf/httpd.conf && \
    echo "    SetHandler server-status" >> /usr/local/apache2/conf/httpd.conf && \
    echo "    Require all granted" >> /usr/local/apache2/conf/httpd.conf && \
    echo "</Location>" >> /usr/local/apache2/conf/httpd.conf

# Expose port 80
EXPOSE 80

# Start Apache in foreground
CMD ["httpd-foreground"]
