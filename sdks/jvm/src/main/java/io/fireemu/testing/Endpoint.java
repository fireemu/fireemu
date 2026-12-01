package io.fireemu.testing;

import java.util.Objects;

/** Describes a bound emulator service endpoint. */
public final class Endpoint {
    private final String host;
    private final int port;
    private final String url;

    public Endpoint(String host, int port, String url) {
        this.host = Objects.requireNonNull(host, "host");
        this.port = port;
        this.url = Objects.requireNonNull(url, "url");
    }

    public String host() {
        return host;
    }

    public int port() {
        return port;
    }

    public String url() {
        return url;
    }

    @Override
    public String toString() {
        return "Endpoint{host='" + host + "', port=" + port + ", url='" + url + "'}";
    }
}
