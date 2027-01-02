package dev.lanshi.aiops.infrastructure.integrations.approvals;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/**
 * JDK 25 HttpClient transport for approval and Feishu HTTP calls.
 */
public final class JdkApprovalHttpTransport implements ApprovalHttpTransport {

    private final HttpClient client;

    public JdkApprovalHttpTransport() {
        this.client = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    }

    @Override
    public Response send(Request request) {
        var builder = HttpRequest.newBuilder(request.uri())
            .timeout(request.timeout());
        if (request.headers() != null) {
            request.headers().forEach((key, value) ->
                builder.header(key, value)
            );
        }
        if ("GET".equalsIgnoreCase(request.method())) {
            builder.GET();
        } else {
            var publisher = request.body() == null
                ? HttpRequest.BodyPublishers.noBody()
                : HttpRequest.BodyPublishers.ofString(
                    request.body(),
                    StandardCharsets.UTF_8
                );
            builder.method(request.method(), publisher);
        }
        try {
            var response = client.send(
                builder.build(),
                HttpResponse.BodyHandlers.ofByteArray()
            );
            return new Response(
                response.statusCode(),
                response.body() == null ? new byte[0] : response.body()
            );
        } catch (HttpTimeoutException exception) {
            throw new ApprovalHttpTransportException(
                true,
                "HTTP timeout",
                exception
            );
        } catch (InterruptedException exception) {
            Thread.currentThread().interrupt();
            throw new ApprovalHttpTransportException(
                false,
                "HTTP interrupted",
                exception
            );
        } catch (IOException exception) {
            throw new ApprovalHttpTransportException(
                false,
                "HTTP transport failed",
                exception
            );
        }
    }
}
