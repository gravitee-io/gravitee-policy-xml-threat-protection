/**
 * Copyright (C) 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *         http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.policy.threatprotection.xml;

import static io.gravitee.policy.threatprotection.xml.XmlThreatProtectionPolicyTest.contentTypeHeaders;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;

import io.gravitee.common.http.MediaType;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.reactive.api.ExecutionFailure;
import io.gravitee.gateway.reactive.api.context.HttpExecutionContext;
import io.gravitee.gateway.reactive.api.context.HttpRequest;
import io.gravitee.gateway.reactive.api.context.MessageExecutionContext;
import io.reactivex.rxjava3.core.Flowable;
import io.reactivex.rxjava3.core.FlowableTransformer;
import io.reactivex.rxjava3.core.Maybe;
import io.reactivex.rxjava3.observers.TestObserver;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;

@RunWith(MockitoJUnitRunner.class)
public class XmlThreatProtectionPolicyReactiveTest {

    private static final int MAX_LENGTH = 100;

    @Mock
    private HttpExecutionContext ctx;

    @Mock
    private HttpRequest request;

    private final XmlThreatProtectionPolicyConfiguration configuration = new XmlThreatProtectionPolicyConfiguration();
    private final AtomicInteger readChunks = new AtomicInteger();
    private final AtomicReference<String> forwardedBody = new AtomicReference<>();
    private final AtomicReference<ExecutionFailure> failure = new AtomicReference<>();

    @Before
    public void before() {
        configuration.setMaxLength(MAX_LENGTH);
        lenient().when(ctx.request()).thenReturn(request);
        lenient().when(request.headers()).thenReturn(contentTypeHeaders(MediaType.APPLICATION_XML));
        lenient()
            .when(ctx.interruptBodyWith(any()))
            .thenAnswer(invocation -> {
                failure.set(invocation.getArgument(0));
                return Maybe.error(new IllegalStateException("interrupted"));
            });
    }

    @Test
    public void shouldForwardBodyUnchanged() {
        withChunks(Flowable.just("<test>", "value", "</test>"));

        execute().assertComplete();

        assertThat(forwardedBody).hasValue("<test>value</test>");
        assertThat(failure).hasValue(null);
    }

    @Test
    public void shouldPassEmptyBodyThrough() {
        withChunks(Flowable.empty());

        execute().assertComplete();

        assertThat(forwardedBody).hasValue(null);
        assertThat(failure).hasValue(null);
    }

    @Test
    public void shouldRejectInvalidXml() {
        withChunks(Flowable.just("Invalid"));

        execute();

        assertFailure(400, "XML_THREAT_DETECTED", "Bad Request");
    }

    @Test
    public void shouldRejectWhenMaxLengthExceeded() {
        withChunks(Flowable.just("<test>" + "a".repeat(MAX_LENGTH) + "</test>"));

        execute();

        assertFailure(400, "XML_THREAT_MAX_LENGTH", "Bad Request");
    }

    @Test
    public void shouldStopReadingWhenBodyCannotFitInMaxLength() {
        withChunks(Flowable.range(0, 1000).map(i -> "a".repeat(MAX_LENGTH)));

        execute();

        assertFailure(400, "XML_THREAT_MAX_LENGTH", "Bad Request");
        assertThat(readChunks).hasValue(4);
    }

    @Test
    public void shouldAcceptMultiByteBodyWithinMaxLength() {
        String body = "<a>" + "€".repeat(MAX_LENGTH - 7) + "</a>";
        withChunks(Flowable.just(body));

        execute().assertComplete();

        assertThat(forwardedBody).hasValue(body);
    }

    @Test
    public void shouldReadWholeBodyWhenMaxLengthIsNotSet() {
        assertWholeBodyIsRead(null);
    }

    @Test
    public void shouldReadWholeBodyWhenMaxLengthIsNegative() {
        assertWholeBodyIsRead(-1);
    }

    @Test
    public void shouldFailWithServerErrorWhenValidationCannotRun() {
        XmlThreatProtectionPolicyConfiguration brokenConfiguration = new XmlThreatProtectionPolicyConfiguration() {
            @Override
            public Integer getMaxElements() {
                throw new IllegalStateException("broken configuration");
            }
        };
        withChunks(Flowable.just("<test/>"));

        new XmlThreatProtectionPolicy(brokenConfiguration).onRequest(ctx).test();

        assertFailure(500, null, "Server error");
    }

    @Test
    public void shouldPropagateErrorsOfTheRequestBody() {
        IOException connectionClosed = new IOException("Connection closed");
        withChunks(Flowable.just("<test>").concatWith(Flowable.error(connectionClosed)));

        execute().assertError(connectionClosed);

        assertThat(failure).hasValue(null);
    }

    @Test
    public void shouldNotReadBodyWhenContentTypeIsNotXml() {
        lenient().when(request.headers()).thenReturn(contentTypeHeaders(MediaType.APPLICATION_JSON));

        execute().assertComplete();

        verify(request, never()).onChunks(any());
    }

    @Test
    public void shouldNotReadBodyOfWebSocketRequest() {
        lenient().when(request.headers()).thenReturn(contentTypeHeaders());
        lenient().when(request.isWebSocket()).thenReturn(true);

        execute().assertComplete();

        verify(request, never()).onChunks(any());
    }

    @Test
    public void shouldFailOnMessages() {
        XmlThreatProtectionPolicy cut = new XmlThreatProtectionPolicy(configuration);
        MessageExecutionContext messageCtx = mock(MessageExecutionContext.class);

        cut.onMessageRequest(messageCtx).test().assertError(UnsupportedOperationException.class);
        cut.onMessageResponse(messageCtx).test().assertError(UnsupportedOperationException.class);
    }

    private void assertWholeBodyIsRead(Integer maxLength) {
        configuration.setMaxLength(maxLength);
        withChunks(
            Flowable.just("<test>").concatWith(Flowable.just("a".repeat(MAX_LENGTH)).repeat(1000)).concatWith(Flowable.just("</test>"))
        );

        execute().assertComplete();

        assertThat(readChunks).hasValue(1002);
        assertThat(failure).hasValue(null);
    }

    private TestObserver<Void> execute() {
        return new XmlThreatProtectionPolicy(configuration).onRequest(ctx).test();
    }

    private void withChunks(Flowable<String> chunks) {
        lenient()
            .when(request.onChunks(any()))
            .thenAnswer(invocation -> {
                FlowableTransformer<Buffer, Buffer> onChunks = invocation.getArgument(0);
                return chunks
                    .doOnNext(chunk -> readChunks.incrementAndGet())
                    .map(Buffer::buffer)
                    .compose(onChunks)
                    .doOnNext(body -> forwardedBody.set(body.toString()))
                    .ignoreElements();
            });
    }

    private void assertFailure(int statusCode, String key, String message) {
        assertThat(forwardedBody).hasValue(null);
        assertThat(failure.get()).isNotNull();
        assertThat(failure.get().statusCode()).isEqualTo(statusCode);
        assertThat(failure.get().key()).isEqualTo(key);
        assertThat(failure.get().message()).isEqualTo(message);
        assertThat(failure.get().contentType()).isEqualTo(MediaType.TEXT_PLAIN);
    }
}
