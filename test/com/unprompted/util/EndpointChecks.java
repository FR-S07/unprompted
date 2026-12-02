package com.unprompted.util;

import com.unprompted.exception.InvalidInputException;
import java.net.InetAddress;

public final class EndpointChecks {
    public static boolean pinsValidatedAddress() throws Exception {
        InetAddress publicIp = InetAddress.getByAddress("example.invalid", new byte[] {8, 8, 8, 8});
        var endpoint = SafeFetcher.validatedEndpoint(new InetAddress[] {publicIp}, 443);
        if (endpoint.getAddress() != publicIp || endpoint.getPort() != 443) return false;
        try {
            SafeFetcher.validatedEndpoint(new InetAddress[] {publicIp, InetAddress.getLoopbackAddress()}, 443);
            return false;
        } catch (InvalidInputException expected) {
            return true;
        }
    }
}