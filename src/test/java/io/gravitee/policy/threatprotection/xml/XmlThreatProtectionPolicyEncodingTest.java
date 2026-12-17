/*
 * Copyright © 2015 The Gravitee team (http://gravitee.io)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package io.gravitee.policy.threatprotection.xml;

import static io.gravitee.policy.threatprotection.xml.XmlThreatProtectionPolicyTest.contentTypeHeaders;
import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.when;

import io.gravitee.common.http.MediaType;
import io.gravitee.gateway.api.Request;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.api.stream.ReadWriteStream;
import io.gravitee.policy.api.PolicyChain;
import io.gravitee.policy.api.PolicyResult;
import java.io.ByteArrayOutputStream;
import java.nio.charset.Charset;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;

@RunWith(MockitoJUnitRunner.Silent.class)
public class XmlThreatProtectionPolicyEncodingTest {

    private static final String FORWARDED = "forwarded";
    private static final String NOT_WELL_FORMED = "XML_THREAT_DETECTED";
    private static final String BOM = "\uFEFF";

    @Mock
    private Request request;

    @Mock
    private PolicyChain policyChain;

    private final XmlThreatProtectionPolicyConfiguration configuration = new XmlThreatProtectionPolicyConfiguration();

    @Before
    public void before() {
        when(request.headers()).thenReturn(contentTypeHeaders(MediaType.APPLICATION_XML));
    }

    @Test
    public void shouldAcceptBodyInItsDeclaredEncoding() {
        assertThat(validate("ISO-8859-1", "<test name='é'>déjà</test>", ISO_8859_1)).isEqualTo(FORWARDED);
        assertThat(validate("windows-1252", "<test>“déjà” 10 €</test>", Charset.forName("windows-1252"))).isEqualTo(FORWARDED);
        assertThat(validate("Shift_JIS", "<test>表示ゾーン</test>", Charset.forName("Shift_JIS"))).isEqualTo(FORWARDED);
        assertThat(validate("GBK", "<test>中文內容</test>", Charset.forName("GBK"))).isEqualTo(FORWARDED);
        assertThat(validate("utf8", "<prénom>€ 😀</prénom>", UTF_8)).isEqualTo(FORWARDED);
    }

    @Test
    public void shouldAcceptUtf8BodyThatDeclaresAnotherEncoding() {
        for (String encoding : new String[] { "utf-16", "UTF-16LE", "utf-32", "IBM037", "ISO-8859-1", "windows-1252", "us-ascii" }) {
            assertThat(validate(encoding, "<test name='é'>déjà 10 €</test>", UTF_8)).as(encoding).isEqualTo(FORWARDED);
            assertThat(validate(BOM, encoding, "<test>déjà</test>", UTF_8)).as(encoding + " with a BOM").isEqualTo(FORWARDED);
        }
    }

    @Test
    public void shouldAcceptInvalidBytesInUtf8Body() {
        assertThat(validate("utf-8", "<test>déjà</test>", ISO_8859_1)).isEqualTo(FORWARDED);
        assertThat(validate("windows-1252", "<test>\u0081\u009d</test>", ISO_8859_1)).isEqualTo(FORWARDED);
    }

    @Test
    public void shouldRejectUnknownEncoding() {
        assertThat(validate("x-unknown", "<test/>", UTF_8)).isEqualTo(NOT_WELL_FORMED);
        assertThat(validate("not_a:valid.name", "<test/>", UTF_8)).isEqualTo(NOT_WELL_FORMED);
    }

    @Test
    public void shouldRejectBodyNotWellFormedInItsDeclaredEncoding() {
        String body = "<prénom/>";

        assertThat(validate("utf-8", body, UTF_8)).isEqualTo(FORWARDED);
        assertThat(validate("ISO-8859-1", body, UTF_8)).isEqualTo(NOT_WELL_FORMED);
    }

    @Test
    public void shouldApplyLimitsInTheDeclaredEncoding() {
        configuration.setMaxAttributeValueLength(10);
        String body = "<test name='éééééé'/>";

        assertThat(validate("utf-8", body, UTF_8)).isEqualTo(FORWARDED);
        assertThat(validate("ISO-8859-1", body, ISO_8859_1)).isEqualTo(FORWARDED);
        assertThat(validate("ISO-8859-1", body, UTF_8)).isEqualTo("XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH");
    }

    private String validate(String declaredEncoding, String xml, Charset charset) {
        return validate("", declaredEncoding, xml, charset);
    }

    private String validate(String prefix, String declaredEncoding, String xml, Charset charset) {
        byte[] body = (prefix + "<?xml version=\"1.0\" encoding=\"" + declaredEncoding + "\"?>" + xml).getBytes(charset);
        StringBuilder outcome = new StringBuilder();
        doAnswer(invocation -> outcome.append(invocation.<PolicyResult>getArgument(0).key()))
            .when(policyChain)
            .streamFailWith(any());
        ByteArrayOutputStream forwarded = new ByteArrayOutputStream();
        ReadWriteStream<Buffer> stream = new XmlThreatProtectionPolicy(configuration).onRequestContent(request, policyChain);
        stream.bodyHandler(buffer -> forwarded.writeBytes(buffer.getBytes()));
        stream.endHandler(end -> outcome.append(FORWARDED));

        stream.write(Buffer.buffer(body));
        stream.end();

        assertThat(forwarded.toByteArray()).isEqualTo(outcome.toString().equals(FORWARDED) ? body : new byte[0]);
        return outcome.toString();
    }
}
