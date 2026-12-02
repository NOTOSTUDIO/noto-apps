FROM php:8.3-apache
RUN apt-get update && apt-get install -y --no-install-recommends libzip-dev \
    && docker-php-ext-install zip && rm -rf /var/lib/apt/lists/* \
    && a2enmod setenvif
COPY deploy/uploads.ini /usr/local/etc/php/conf.d/noto-uploads.ini
COPY deploy/apache.conf /etc/apache2/conf-enabled/noto.conf
COPY index.html portal.php website-cms.php website-defaults.json noto-zip-release.json noto-zip-update.json noto-zip-1.0.27-alpha-win-x64.zip /var/www/html/
