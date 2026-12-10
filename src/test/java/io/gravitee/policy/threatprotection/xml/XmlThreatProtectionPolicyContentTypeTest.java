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

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import io.gravitee.common.http.MediaType;
import io.gravitee.gateway.api.Request;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.api.stream.ReadWriteStream;
import io.gravitee.policy.api.PolicyChain;
import io.gravitee.policy.api.PolicyResult;
import java.util.Arrays;
import java.util.Collection;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.mockito.ArgumentCaptor;

/**
 * Content types for which the body must be validated, so an over-deep body is rejected: XML media types, but also a
 * missing or unparsable <code>Content-Type</code>, which cannot be ruled out as non-XML.
 */
@RunWith(Parameterized.class)
public class XmlThreatProtectionPolicyContentTypeTest {

    @Parameterized.Parameters(name = "{0}")
    public static Collection<Object[]> contentTypes() {
        return Arrays.asList(
            new Object[][] {
                { "charset parameter", new String[] { "text/xml; charset=utf-8" } },
                { "mixed case", new String[] { "Application/XML" } },
                { "legacy x-xml subtype", new String[] { "application/x-xml" } },
                { "vendor xml subtype", new String[] { "application/vnd.foo.xml" } },
                { "soap 1.2 with action", new String[] { "application/soap+xml; charset=utf-8; action=\"urn:x\"" } },
                { "one of several is xml", new String[] { MediaType.APPLICATION_JSON, "text/xml; charset=utf-8" } },
                { "xml first of several", new String[] { MediaType.APPLICATION_XML, MediaType.APPLICATION_JSON } },
                { "no content type", new String[] {} },
                { "invalid content type", new String[] { "not a media type" } },
                { "comma joined, xml first", new String[] { "text/xml, application/json" } },
                { "comma joined, xml last", new String[] { "application/json, text/xml" } },
            }
        );
    }

    @Parameterized.Parameter(0)
    public String description;

    @Parameterized.Parameter(1)
    public String[] contentTypes;

    @Test
    public void shouldRejectXmlExceedingMaxDepth() {
        Request request = mock(Request.class);
        PolicyChain policyChain = mock(PolicyChain.class);
        when(request.headers()).thenReturn(XmlThreatProtectionPolicyTest.contentTypeHeaders(contentTypes));

        XmlThreatProtectionPolicyConfiguration configuration = new XmlThreatProtectionPolicyConfiguration();
        configuration.setMaxDepth(1);
        XmlThreatProtectionPolicy cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEnd = new AtomicBoolean(false);
        final AtomicBoolean hasForwardedBody = new AtomicBoolean(false);
        readWriteStream.endHandler(result -> hasCalledEnd.set(true));
        readWriteStream.bodyHandler(buffer -> hasForwardedBody.set(true));

        readWriteStream.write(Buffer.buffer("<test><child><subChild></subChild></child></test>"));
        readWriteStream.end();

        assertThat(hasCalledEnd).isFalse();
        assertThat(hasForwardedBody).isFalse();
        ArgumentCaptor<PolicyResult> result = ArgumentCaptor.forClass(PolicyResult.class);
        verify(policyChain).streamFailWith(result.capture());
        assertThat(result.getValue().statusCode()).isEqualTo(400);
        assertThat(result.getValue().key()).isEqualTo("XML_THREAT_MAX_DEPTH");
    }
}
