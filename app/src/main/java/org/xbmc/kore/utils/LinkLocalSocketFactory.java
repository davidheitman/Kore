package org.xbmc.kore.utils;

import org.xbmc.kore.host.HostInfo;

import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.NetworkInterface;
import java.net.Socket;
import java.net.SocketAddress;
import java.net.UnknownHostException;

import javax.net.SocketFactory;

/**
 * Socket factory for OkHttp clients that talk to a host on a link local IPv6
 * address, such as fe80::1%wlan0.
 *
 * A link local address only means something together with the interface it
 * is on, and the zone index after the "%" says which. OkHttp refuses any URL
 * that carries one, so {@link HostInfo#getHttpURL()} leaves it off, and the
 * address OkHttp then connects to has no scope, which the kernel rejects.
 * The sockets made here put the host's zone back on any link local address
 * that arrives without one, just before connecting.
 */
public class LinkLocalSocketFactory extends SocketFactory {
    private final String zone;

    private LinkLocalSocketFactory(String zone) {
        this.zone = zone;
    }

    /**
     * Returns a factory for the given host, or null if its address carries
     * no zone index and the default factory will do
     */
    public static SocketFactory forHost(HostInfo hostInfo) {
        String zone = hostInfo.getAddressZone();
        return zone == null ? null : new LinkLocalSocketFactory(zone);
    }

    private SocketAddress withZone(SocketAddress endpoint) throws IOException {
        if (!(endpoint instanceof InetSocketAddress)) {
            return endpoint;
        }
        InetSocketAddress socketAddress = (InetSocketAddress) endpoint;
        InetAddress address = socketAddress.getAddress();
        if (!(address instanceof Inet6Address) ||
            !address.isLinkLocalAddress() ||
            ((Inet6Address) address).getScopeId() != 0) {
            return endpoint;
        }

        // The zone is an interface name, or its index as a number
        Inet6Address scoped;
        NetworkInterface networkInterface = NetworkInterface.getByName(zone);
        if (networkInterface != null) {
            scoped = Inet6Address.getByAddress(null, address.getAddress(), networkInterface);
        } else {
            try {
                scoped = Inet6Address.getByAddress(null, address.getAddress(), Integer.parseInt(zone));
            } catch (NumberFormatException e) {
                throw new UnknownHostException("No network interface named " + zone);
            }
        }
        return new InetSocketAddress(scoped, socketAddress.getPort());
    }

    @Override
    public Socket createSocket() {
        return new Socket() {
            @Override
            public void connect(SocketAddress endpoint, int timeout) throws IOException {
                super.connect(withZone(endpoint), timeout);
            }
        };
    }

    @Override
    public Socket createSocket(String host, int port) throws IOException {
        Socket socket = createSocket();
        socket.connect(new InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(String host, int port, InetAddress localHost, int localPort) throws IOException {
        Socket socket = createSocket();
        socket.bind(new InetSocketAddress(localHost, localPort));
        socket.connect(new InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(InetAddress host, int port) throws IOException {
        Socket socket = createSocket();
        socket.connect(new InetSocketAddress(host, port));
        return socket;
    }

    @Override
    public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) throws IOException {
        Socket socket = createSocket();
        socket.bind(new InetSocketAddress(localAddress, localPort));
        socket.connect(new InetSocketAddress(address, port));
        return socket;
    }
}
