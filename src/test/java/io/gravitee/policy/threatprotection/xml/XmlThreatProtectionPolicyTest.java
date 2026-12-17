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

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static com.github.tomakehurst.wiremock.core.WireMockConfiguration.wireMockConfig;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;

import com.ctc.wstx.stax.WstxInputFactory;
import com.ctc.wstx.util.InternCache;
import com.ctc.wstx.util.SymbolTable;
import com.github.tomakehurst.wiremock.junit.WireMockRule;
import io.gravitee.common.http.MediaType;
import io.gravitee.gateway.api.Request;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.api.http.HttpHeaderNames;
import io.gravitee.gateway.api.http.HttpHeaders;
import io.gravitee.gateway.api.stream.BufferedReadWriteStream;
import io.gravitee.gateway.api.stream.ReadWriteStream;
import io.gravitee.gateway.api.stream.SimpleReadWriteStream;
import io.gravitee.policy.api.PolicyChain;
import io.gravitee.policy.api.PolicyResult;
import java.lang.reflect.Field;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;
import java.util.stream.IntStream;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.junit.MockitoJUnitRunner;

/**
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
@RunWith(MockitoJUnitRunner.class)
public class XmlThreatProtectionPolicyTest {

    @Mock
    private Request request;

    @Mock
    private PolicyChain policyChain;

    XmlThreatProtectionPolicyConfiguration configuration;

    private XmlThreatProtectionPolicy cut;

    @Rule
    public WireMockRule wireMockRule = new WireMockRule(wireMockConfig().dynamicPort());

    @Before
    public void before() {
        configuration = new XmlThreatProtectionPolicyConfiguration();
        configuration.setMaxChildrenPerElement(100);
        configuration.setMaxDepth(1000);
        configuration.setMaxAttributesPerElement(100);
        configuration.setMaxAttributeValueLength(100);
        configuration.setMaxElements(100);
        configuration.setMaxEntities(100);
        configuration.setMaxEntityDepth(1000);
        configuration.setMaxTextValueLength(100);
        configuration.setMaxLength(1000);

        HttpHeaders httpHeaders = HttpHeaders.create().add(HttpHeaderNames.CONTENT_TYPE, MediaType.APPLICATION_XML);
        when(request.headers()).thenReturn(httpHeaders);
    }

    @Test
    public void shouldSkipWhenContentTypeIsNotXml() {
        withContentTypes(MediaType.APPLICATION_JSON);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<?> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNull();
    }

    @Test
    public void shouldSkipMultipartXopEnvelope() {
        withContentTypes("multipart/related; type=\"application/xop+xml\"");
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<?> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNull();
    }

    @Test
    public void shouldAcceptEmptyBodyWhenNoContentType() {
        withContentTypes();

        assertEmptyBodyPassesThrough();
    }

    @Test
    public void shouldAcceptEmptyBodyWhenContentTypeIsXml() {
        withContentTypes(MediaType.APPLICATION_XML);

        assertEmptyBodyPassesThrough();
    }

    private void assertEmptyBodyPassesThrough() {
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isTrue();
        verifyNoInteractions(policyChain);
    }

    private void withContentTypes(String... contentTypes) {
        reset(request);
        when(request.headers()).thenReturn(contentTypeHeaders(contentTypes));
    }

    static HttpHeaders contentTypeHeaders(String... contentTypes) {
        HttpHeaders httpHeaders = HttpHeaders.create();
        for (String contentType : contentTypes) {
            httpHeaders.add(HttpHeaderNames.CONTENT_TYPE, contentType);
        }
        return httpHeaders;
    }

    @Test
    public void shouldAcceptValidXml() {
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();

        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);
        final AtomicReference<String> forwardedBody = new AtomicReference<>();
        readWriteStream.bodyHandler(buffer -> forwardedBody.set(buffer.toString()));

        readWriteStream.write(Buffer.buffer("<test valid=\"true\">value</test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isTrue();
        assertThat(forwardedBody).hasValue("<test valid=\"true\">value</test>");

        verifyNoInteractions(policyChain);
    }

    @Test
    public void shouldRejectNonXmlBodyWhenNoContentType() {
        withContentTypes();
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("{\"a\":1}"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();
        ArgumentCaptor<PolicyResult> result = ArgumentCaptor.forClass(PolicyResult.class);
        verify(policyChain).streamFailWith(result.capture());
        assertThat(result.getValue().statusCode()).isEqualTo(400);
        assertThat(result.getValue().key()).isEqualTo("XML_THREAT_DETECTED");
    }

    @Test
    public void shouldRejectInvalidXml() {
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();

        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("Invalid"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxTextValueLengthExceeded() {
        configuration.setMaxTextValueLength(4);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();

        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("<test valid=\"true\">value</test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxLengthExceeded() {
        configuration.setMaxLength(1);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("<test valid=\"false\">1234</test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxAttributesPerElementExceeded() {
        configuration.setMaxAttributesPerElement(1);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(
            Buffer.buffer(
                "<test valid=\"true\" valid2=\"false\" valid3=\"false\" valid4=\"false\" valid5=\"false\" valid6=\"false\" valid7=\"false\" valid8=\"false\" valid9=\"false\">1234</test>"
            )
        );
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxChildrenExceeded() {
        configuration.setMaxChildrenPerElement(1);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("<test><child1></child1><child2></child2></test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxDepthExceeded() {
        configuration.setMaxDepth(1);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("<test><child><subChild></subChild></child></test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenEntityMaxDepthExceeded() {
        configuration.setMaxEntityDepth(4);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(
            Buffer.buffer(
                "<!DOCTYPE test [\n" +
                    "<!ENTITY lol \"lol\">\n" +
                    "<!ENTITY lol2 \"&lol; &lol;\">\n" +
                    "<!ENTITY lol3 \"&lol2; &lol2;\">\n" +
                    "<!ENTITY lol4 \"&lol3; &lol3;\">\n" +
                    "<!ENTITY lol5 \"&lol4; &lol4;\">\n" +
                    "]>\n" +
                    "<test>&lol5;</test>"
            )
        );
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxEntitiesExceeded() {
        configuration.setMaxEntities(1);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(
            Buffer.buffer(
                "<!DOCTYPE test [\n" + "<!ENTITY lol \"lol\">\n" + "<!ENTITY lol2 \"&lol; &lol;\">\n" + "]>\n" + "<test>&lol2;</test>"
            )
        );
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectWhenMaxElementsExceeded() {
        configuration.setMaxElements(2);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("<test><element1 /><element2 /><element3 /></test>"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldRejectExternalEntities() {
        configuration.setAllowExternalEntities(false);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        // Perform an injection of logback xml file.
        String path = getClass().getResource("/logback-test.xml").getPath();

        readWriteStream.write(
            Buffer.buffer(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n" +
                    "<!DOCTYPE foo [ <!ENTITY xxe SYSTEM \"file://" +
                    path +
                    "\"> ]>\n" +
                    "<stockCheck><productId>&xxe;</productId></stockCheck>"
            )
        );
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();

        verify(policyChain, times(1)).streamFailWith(any(PolicyResult.class));
    }

    @Test
    public void shouldNotRejectExternalEntities() {
        configuration.setAllowExternalEntities(true);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        int port = wireMockRule.port();
        stubFor(
            get(urlEqualTo("/evil.dtd")).willReturn(
                aResponse()
                    .withStatus(200)
                    .withBody("<!ENTITY % all \"<!ENTITY send SYSTEM 'http://localhost:" + port + "/collector'>\">" + "%all;")
            )
        );
        stubFor(get(urlEqualTo("/collector")).willReturn(aResponse().withStatus(200)));

        String path = getClass().getResource("/logback-test.xml").getPath();

        readWriteStream.write(
            Buffer.buffer(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n" +
                    "<!DOCTYPE data [\n" +
                    "  <!ENTITY % file SYSTEM \"file://" +
                    path +
                    "\">\n" +
                    "  <!ENTITY % dtd SYSTEM \"http://localhost:" +
                    port +
                    "/evil.dtd\">\n" +
                    "  %dtd;\n" +
                    "]>\n" +
                    "<data></data>"
            )
        );

        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isTrue();

        verify(0, getRequestedFor(urlEqualTo("/evil.dtd")));
        verify(0, getRequestedFor(urlEqualTo("/collector")));
        verifyNoInteractions(policyChain);
    }

    @Test
    public void shouldRejectExternalEntities_undeclaredEntity() {
        configuration.setAllowExternalEntities(true);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);

        assertThat(readWriteStream).isNotNull();
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        int port = wireMockRule.port();
        stubFor(
            get(urlEqualTo("/evil.dtd")).willReturn(
                aResponse()
                    .withStatus(200)
                    .withBody("<!ENTITY % all \"<!ENTITY send SYSTEM 'http://localhost:" + port + "/collector'>\">" + "%all;")
            )
        );
        stubFor(get(urlEqualTo("/collector")).willReturn(aResponse().withStatus(200)));

        String path = getClass().getResource("/logback-test.xml").getPath();

        readWriteStream.write(
            Buffer.buffer(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n" +
                    "<!DOCTYPE data [\n" +
                    "  <!ENTITY % file SYSTEM \"file://" +
                    path +
                    "\">\n" +
                    "  <!ENTITY % dtd SYSTEM \"http://localhost:" +
                    port +
                    "/evil.dtd\">\n" +
                    "  %dtd;\n" +
                    "]>\n" +
                    "<data>&send;</data>"
            )
        );

        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();
    }

    @Test
    public void shouldRejectExternalDtdWhenExternalEntitiesNotAllowed() {
        configuration.setAllowExternalEntities(false);

        assertRejected("<!DOCTYPE test SYSTEM \"http://localhost/test.dtd\"><test/>", "XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN");
    }

    @Test
    public void shouldRejectPublicExternalDtdWhenExternalEntitiesNotAllowed() {
        configuration.setAllowExternalEntities(false);

        assertRejected(
            "<!DOCTYPE test PUBLIC \"-//Test//DTD Test//EN\" \"http://localhost/test.dtd\"><test/>",
            "XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN"
        );
    }

    @Test
    public void shouldRejectEmptyExternalDtdWhenExternalEntitiesNotAllowed() {
        configuration.setAllowExternalEntities(false);

        for (String document : List.of(
            "<!DOCTYPE test SYSTEM \"\"><test/>",
            "<?xml version='1.0'?>\r\n<!-- é€😀 <!DOCTYPE test> -->\r\n<!DOCTYPE\n\ttest\r\nSYSTEM  ''  [<!ENTITY value \"1\">]>\n<test/>",
            "<!DOCTYPE test PUBLIC \"\" \"\"><test/>"
        )) {
            reset(policyChain);
            assertRejected(document, "XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN");
        }
    }

    @Test
    public void shouldAcceptEmptyExternalDtdWhenExternalEntitiesAllowed() {
        configuration.setAllowExternalEntities(true);

        assertForwardedUnchanged("<!DOCTYPE test SYSTEM \"\"><test/>");
    }

    @Test
    public void shouldAcceptExternalDtdWhenExternalEntitiesAllowed() {
        configuration.setAllowExternalEntities(true);
        stubFor(get(urlEqualTo("/test.dtd")).willReturn(aResponse().withStatus(200)));

        assertForwardedUnchanged("<!DOCTYPE test SYSTEM \"http://localhost:" + wireMockRule.port() + "/test.dtd\"><test/>");

        verify(0, getRequestedFor(urlEqualTo("/test.dtd")));
    }

    @Test
    public void shouldAcceptInternalDtdWhenExternalEntitiesNotAllowed() {
        configuration.setAllowExternalEntities(false);

        assertForwardedUnchanged("<!DOCTYPE test [<!ENTITY value \"1\">]><test>&value;</test>");
        assertForwardedUnchanged("<!DOCTYPE test><test/>");
        assertForwardedUnchanged("<!-- <!DOCTYPE test SYSTEM \"\"> --><!DOCTYPE SYSTEM [<!-- SYSTEM \"\" -->]><SYSTEM/>");
    }

    @Test
    public void shouldApplyMaxAttributeValueLengthToDefaultValues() {
        configuration.setMaxAttributeValueLength(10);
        String tooLong = "a".repeat(11);

        for (String declarations : List.of(
            "<!ATTLIST test attribute CDATA '" + tooLong + "'>",
            "<!ATTLIST test attribute CDATA #FIXED '" + tooLong + "'>",
            "<!ENTITY value '" + tooLong + "'><!ATTLIST test attribute CDATA '&value;'>",
            "<!ATTLIST test xmlns CDATA '" + tooLong + "'>",
            "<!ATTLIST test xmlns:p CDATA #FIXED '" + tooLong + "'>"
        )) {
            reset(policyChain);
            assertRejected("<!DOCTYPE test [" + declarations + "]><test/>", "XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH");
        }
    }

    @Test
    public void shouldAcceptDefaultValuesWithinMaxAttributeValueLength() {
        configuration.setMaxAttributeValueLength(10);

        assertForwardedUnchanged(
            "<!DOCTYPE test [<!ATTLIST test attribute CDATA 'aaaaaaaaaa' xmlns:p CDATA 'urn:aaaaaa'>]><test other='aaaaaaaaaa'/>"
        );
    }

    @Test
    public void shouldAcceptAnyDefaultValueWhenMaxAttributeValueLengthIsNotSet() {
        for (Integer noLimit : new Integer[] { null, -1 }) {
            configuration.setMaxAttributeValueLength(noLimit);

            assertForwardedUnchanged("<!DOCTYPE test [<!ATTLIST test attribute CDATA '" + "a".repeat(200) + "'>]><test/>");
        }
    }

    @Test
    public void shouldAcceptEmptyDefaultNamespaces() {
        for (Integer limit : new Integer[] { null, 10 }) {
            configuration.setMaxAttributeValueLength(limit);

            assertForwardedUnchanged("<!DOCTYPE test [<!ATTLIST test xmlns CDATA ''>]><test/>");
            assertForwardedUnchanged("<!DOCTYPE test [<!ATTLIST child xmlns CDATA #FIXED ''>]><test><child/></test>");
            assertForwardedUnchanged("<?xml version='1.1'?><!DOCTYPE test [<!ATTLIST test xmlns:p CDATA ''>]><test/>");
        }
    }

    @Test
    public void shouldApplyMaxAttributesPerElementToDefaultAttributes() {
        configuration.setMaxAttributesPerElement(10);

        for (String prefix : List.of("attribute", "xmlns:p")) {
            reset(policyChain);
            assertRejected(documentWithDefaultAttributes(prefix, 11), "XML_THREAT_MAX_ATTRIBUTES");
        }
    }

    @Test
    public void shouldAcceptDefaultAttributesWithinMaxAttributesPerElement() {
        for (Integer limit : new Integer[] { 10, null, -1 }) {
            configuration.setMaxAttributesPerElement(limit);

            assertForwardedUnchanged(documentWithDefaultAttributes("attribute", 10));
            assertForwardedUnchanged(documentWithDefaultAttributes("xmlns:p", 10));
        }
    }

    private static String documentWithDefaultAttributes(String prefix, int count) {
        String attributes = IntStream.range(0, count)
            .mapToObj(i -> prefix + i + " CDATA 'value'")
            .collect(Collectors.joining(" "));
        return "<!DOCTYPE test [<!ATTLIST test " + attributes + ">]><test/>";
    }

    @Test
    public void shouldRejectWhileReadingWhenBodyCannotFitInMaxLength() {
        configuration.setMaxLength(10);
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer("a".repeat(30)));
        verifyNoInteractions(policyChain);
        readWriteStream.write(Buffer.buffer("a"));

        ArgumentCaptor<PolicyResult> result = ArgumentCaptor.forClass(PolicyResult.class);
        verify(policyChain).streamFailWith(result.capture());
        assertThat(result.getValue().statusCode()).isEqualTo(400);
        assertThat(result.getValue().key()).isEqualTo("XML_THREAT_MAX_LENGTH");

        readWriteStream.write(Buffer.buffer("a"));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();
        verifyNoMoreInteractions(policyChain);
    }

    @Test
    public void shouldParseEachDocumentWithItsOwnSymbols() throws Exception {
        assertForwardedUnchanged("<warmup/>");
        int sizeBefore = sharedSymbolTable().size();

        for (int i = 0; i < 10; i++) {
            assertForwardedUnchanged("<element" + i + " attribute" + i + "=\"value\"/>");
        }

        assertThat(sharedSymbolTable().size()).isEqualTo(sizeBefore);
    }

    @Test
    public void shouldParseEachDocumentWithItsOwnNamespaces() {
        assertForwardedUnchanged("<test xmlns=\"urn:default\" xmlns:p=\"urn:prefixed\" p:attribute=\"value\"/>");

        assertThat(InternCache.getInstance()).doesNotContainKeys("urn:default", "urn:prefixed");
    }

    @Test
    public void shouldParseEachDocumentWithItsOwnDtd() throws Exception {
        configuration.setAllowExternalEntities(true);

        assertForwardedUnchanged("<!DOCTYPE test SYSTEM \"http://localhost/test.dtd\"><test/>");

        assertThat(parserField("mDTDCache").get(cut.getXmlFactory())).isNull();
    }

    private static SymbolTable sharedSymbolTable() throws ReflectiveOperationException {
        return (SymbolTable) parserField("mRootSymbols").get(null);
    }

    /**
     * The parser library does not expose these fields, hence the reflection.
     */
    private static Field parserField(String name) throws ReflectiveOperationException {
        Field field = WstxInputFactory.class.getDeclaredField(name);
        field.setAccessible(true);
        return field;
    }

    private void assertRejected(String body, String expectedKey) {
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);

        readWriteStream.write(Buffer.buffer(body));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isFalse();
        ArgumentCaptor<PolicyResult> result = ArgumentCaptor.forClass(PolicyResult.class);
        verify(policyChain).streamFailWith(result.capture());
        assertThat(result.getValue().statusCode()).isEqualTo(400);
        assertThat(result.getValue().key()).isEqualTo(expectedKey);
    }

    private void assertForwardedUnchanged(String body) {
        cut = new XmlThreatProtectionPolicy(configuration);
        ReadWriteStream<Buffer> readWriteStream = cut.onRequestContent(request, policyChain);
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = spyEndHandler(readWriteStream);
        final AtomicReference<String> forwardedBody = new AtomicReference<>();
        readWriteStream.bodyHandler(buffer -> forwardedBody.set(buffer.toString()));

        readWriteStream.write(Buffer.buffer(body));
        readWriteStream.end();

        assertThat(hasCalledEndOnReadWriteStreamParentClass).isTrue();
        assertThat(forwardedBody).hasValue(body);
        verifyNoInteractions(policyChain);
    }

    /**
     * Replace the endHandler of the resulting ReadWriteStream of the policy execution.
     * This endHandler will set an {@link AtomicBoolean} to {@code true} if its called.
     * It will allow us to verify if super.end() has been called on {@link BufferedReadWriteStream#end()}
     * @param readWriteStream: the {@link ReadWriteStream} to modify
     * @return an AtomicBoolean set to {@code true} if {@link SimpleReadWriteStream#end()}, else {@code false}
     */
    private AtomicBoolean spyEndHandler(ReadWriteStream readWriteStream) {
        final AtomicBoolean hasCalledEndOnReadWriteStreamParentClass = new AtomicBoolean(false);
        readWriteStream.endHandler(__ -> {
            hasCalledEndOnReadWriteStreamParentClass.set(true);
        });
        return hasCalledEndOnReadWriteStreamParentClass;
    }
}
