// SPDX-License-Identifier: MIT
'use strict';

const fs = require('fs');

return {
    panel: function(...parts) {
        function fail(code) {
            http.status(code, code == 403 ? 'Forbidden' : 'Service Unavailable');
            http.write('SDM unavailable');
        }

        // Full SDM also manages updates and backups. Never elevate limited LuCI accounts.
        if (!ctx.authsession || ctx.authuser != 'root')
            return fail(403);

        let method = http.getenv('REQUEST_METHOD');
        let path = join('/', parts);
        let qs = http.getenv('QUERY_STRING') || '';
        if (!match(path, /^(api\/[a-zA-Z0-9_\/-]+|[a-z0-9-]+\.(html|js|css|woff2|webp))$/) ||
            match(qs, /[[:cntrl:] ]/) || length(qs) > 8192)
            return fail(403);

        let size = +(http.getenv('CONTENT_LENGTH') || 0);
        let headers = 'Host: 127.0.0.1:8092\r\nConnection: close\r\n';
        if (method != 'GET') {
            let scheme = http.getenv('HTTPS') == 'on' ? 'https://' : 'http://';
            if (!match(method, /^(POST|PUT|DELETE)$/) || index(path, 'api/') != 0 ||
                http.getenv('HTTP_ORIGIN') != scheme + http.getenv('HTTP_HOST') ||
                !(size >= 0 && size <= 20971520))
                return fail(403);
            if (index(path, 'api/manager-update/') == 0 &&
                http.getenv('CONTENT_TYPE') == 'application/vnd.smartdns.update')
                headers += 'X-SmartDNS-Update: 1\r\n';
            else if (index(path, 'api/manager-update/') != 0 && http.getenv('CONTENT_TYPE') == 'application/json')
                headers += 'Content-Type: application/json\r\n';
            else
                return fail(403);
            headers += 'Content-Length: ' + size + '\r\n';
        }
        else if (size)
            return fail(403);
        if (match(http.getenv('HTTP_ACCEPT_ENCODING') || '', /gzip/))
            headers += 'Accept-Encoding: gzip\r\n';

        // Anonymous temporary file. Only numeric procfs descriptors enter the shell.
        // Never forward LuCI cookies or connect to a caller-specified host.
        let req = fs.mkstemp();
        if (!req) return fail(503);
        let head = method + ' /' + path + (qs ? '?' + qs : '') + ' HTTP/1.1\r\n' + headers + '\r\n';
        if (req.write(head) != length(head)) return fail(503);
        while (size > 0) {
            let chunk = http.input(min(size, 4096));
            if (!length(chunk) || req.write(chunk) != length(chunk))
                return fail(503);
            size -= length(chunk);
        }
        req.flush();
        let nc = fs.access('/usr/bin/nc', 'x') ? '/usr/bin/nc' :
                 fs.access('/bin/nc', 'x') ? '/bin/nc' :
                 fs.access('/usr/bin/netcat', 'x') ? '/usr/bin/netcat' : '/bin/busybox nc';
        let cmd = sprintf('exec %s 127.0.0.1 8092 </proc/%d/fd/%d',
                          nc, +fs.readlink('/proc/self'), req.fileno());
        let reply = fs.popen(cmd, 'r');
        let first = reply && match(reply.read('line') || '', /^HTTP\/1\.1 ([0-9]{3}) (.*)\r\n$/);
        req.close();
        if (!first) {
            if (reply) reply.close();
            return fail(503);
        }
        http.status(+first[1], first[2]);
        http.header('Cache-Control', 'no-store');
        let line;
        while ((line = reply.read('line')) && line != '\r\n') {
            let field = match(line, /^(Content-Type|Content-Encoding|Content-Disposition): ([^\r\n]+)\r\n$/i);
            if (field) http.header(field[1], field[2]);
        }
        while ((line = reply.read(8192)))
            http.write(line);
        reply.close();
    }
};
