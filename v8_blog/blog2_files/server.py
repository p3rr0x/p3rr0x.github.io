#!/usr/bin/env python3
from http.server import SimpleHTTPRequestHandler, HTTPServer

class H(SimpleHTTPRequestHandler):
    def end_headers(self):
        self.send_header('Access-Control-Allow-Origin', '*')
        self.send_header('Access-Control-Allow-Headers', '*')
        self.send_header('Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0')
        self.send_header('Pragma', 'no-cache')
        self.send_header('Expires', '0')
        super().end_headers()

    def do_GET(self):
        # prevent send_head()'s conditional-GET branch from short-circuiting to 304
        self.headers.replace_header('If-Modified-Since', '') if 'If-Modified-Since' in self.headers else None
        for h in ('If-Modified-Since', 'If-None-Match'):
            if h in self.headers:
                del self.headers[h]
        print('GET', self.path, flush=True)
        super().do_GET()

    def do_POST(self):
        n = int(self.headers.get('Content-Length', 0))
        print(self.path, self.rfile.read(n).decode('utf-8', 'replace'), flush=True)
        self.send_response(200)
        self.end_headers()

    def do_OPTIONS(self):
        self.send_response(200)
        self.end_headers()

HTTPServer(('0.0.0.0', 8080), H).serve_forever()