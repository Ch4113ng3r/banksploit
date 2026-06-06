FROM php:8.3-apache

# Enable Apache modules (ssl for HTTPS on :443)
RUN a2enmod rewrite headers ssl

# Install PHP extensions
RUN docker-php-ext-install pdo pdo_mysql mysqli

# Install additional tools for training scenarios
RUN apt-get update && apt-get install -y \
    libxml2-dev \
    && docker-php-ext-install xml soap \
    && apt-get clean

# PHP configuration for vulnerable settings
RUN echo "display_errors=On" >> /usr/local/etc/php/conf.d/banksploit.ini \
    && echo "error_reporting=E_ALL" >> /usr/local/etc/php/conf.d/banksploit.ini \
    && echo "allow_url_include=On" >> /usr/local/etc/php/conf.d/banksploit.ini \
    && echo "file_uploads=On" >> /usr/local/etc/php/conf.d/banksploit.ini \
    && echo "upload_max_filesize=10M" >> /usr/local/etc/php/conf.d/banksploit.ini \
    && echo "session.use_strict_mode=0" >> /usr/local/etc/php/conf.d/banksploit.ini

# Lab stub for the PDF converter. A real HTML->PDF renderer (wkhtmltopdf pulls in
# a large Qt/X stack) is unnecessary for the training: statements.g9 command
# injection happens in how the filename is concatenated into the shell command,
# independent of the base binary. The stub just creates the target file and
# reports success so a NORMAL "Download PDF" doesn't surface a "not found" error,
# while an injected `;id;` still executes and the L3 escapeshellarg() fix still
# neutralises it.
RUN { \
      echo '#!/bin/sh'; \
      echo '# BankSploit lab stub for wkhtmltopdf - real renderer not needed for training.'; \
      echo 'out="$2"'; \
      echo '[ -n "$out" ] && : > "$out" 2>/dev/null'; \
      echo 'echo "Generated PDF: ${out:-statement.pdf}"'; \
    } > /usr/local/bin/wkhtmltopdf \
    && chmod +x /usr/local/bin/wkhtmltopdf

# TLS cert (self-signed, training only) + Apache vhost
COPY apache/certs/banksploit.crt /etc/ssl/banksploit/banksploit.crt
COPY apache/certs/banksploit.key /etc/ssl/banksploit/banksploit.key
COPY apache/vhost.conf /etc/apache2/sites-available/000-default.conf

# Set working directory
WORKDIR /var/www/html

EXPOSE 80 443
