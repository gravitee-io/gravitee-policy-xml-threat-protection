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

import com.ctc.wstx.api.WstxInputProperties;
import com.ctc.wstx.stax.WstxInputFactory;
import com.ctc.wstx.util.SymbolTable;
import com.google.common.cache.Cache;
import com.google.common.cache.CacheBuilder;
import io.gravitee.common.http.HttpStatusCode;
import io.gravitee.common.http.MediaType;
import io.gravitee.gateway.api.Request;
import io.gravitee.gateway.api.buffer.Buffer;
import io.gravitee.gateway.api.http.HttpHeaderNames;
import io.gravitee.gateway.api.http.HttpHeaders;
import io.gravitee.gateway.api.http.stream.TransformableRequestStreamBuilder;
import io.gravitee.gateway.api.stream.BufferedReadWriteStream;
import io.gravitee.gateway.api.stream.ReadWriteStream;
import io.gravitee.gateway.api.stream.SimpleReadWriteStream;
import io.gravitee.gateway.reactive.api.ExecutionFailure;
import io.gravitee.gateway.reactive.api.context.HttpExecutionContext;
import io.gravitee.gateway.reactive.api.context.MessageExecutionContext;
import io.gravitee.gateway.reactive.api.policy.Policy;
import io.gravitee.policy.api.PolicyChain;
import io.gravitee.policy.api.PolicyConfiguration;
import io.gravitee.policy.api.PolicyResult;
import io.gravitee.policy.api.annotations.OnRequestContent;
import io.reactivex.rxjava3.core.Completable;
import io.reactivex.rxjava3.core.Maybe;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.Charset;
import java.time.Duration;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.ExecutionException;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.xml.stream.XMLEventReader;
import javax.xml.stream.XMLInputFactory;
import javax.xml.stream.XMLResolver;
import javax.xml.stream.XMLStreamConstants;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.events.Attribute;
import javax.xml.stream.events.StartDocument;
import javax.xml.stream.events.StartElement;
import javax.xml.stream.events.XMLEvent;
import org.codehaus.stax2.XMLInputFactory2;

/**
 * @author Jeoffrey HAEYAERT (jeoffrey.haeyaert at graviteesource.com)
 * @author GraviteeSource Team
 */
public class XmlThreatProtectionPolicy implements Policy {

    private static final String POLICY_ID = "xml-threat-protection";
    private static final String SERVER_ERROR = "Server error";
    private static final String BAD_REQUEST = "Bad Request";
    private static final String XML_SUBTYPE_SUFFIX = "xml";
    private static final String XML_THREAT_DETECTED_KEY = "XML_THREAT_DETECTED";
    private static final String XML_THREAT_MAX_ATTRIBUTES_KEY = "XML_THREAT_MAX_ATTRIBUTES";
    private static final String XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH_KEY = "XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH";
    private static final String XML_THREAT_MAX_ELEMENTS_KEY = "XML_THREAT_MAX_ELEMENTS";
    private static final String XML_THREAT_MAX_ENTITIES_KEY = "XML_THREAT_MAX_ENTITIES";
    private static final String XML_THREAT_MAX_DEPTH_KEY = "XML_THREAT_MAX_DEPTH";
    private static final String XML_THREAT_MAX_ENTITY_DEPTH_KEY = "XML_THREAT_MAX_ENTITY_DEPTH";
    private static final String XML_THREAT_MAX_CHILD_ELEMENTS_KEY = "XML_THREAT_MAX_CHILD_ELEMENTS";
    private static final String XML_THREAT_MAX_LENGTH_KEY = "XML_THREAT_MAX_LENGTH";
    private static final String XML_THREAT_MAX_TEXT_VALUE_LENGTH_KEY = "XML_THREAT_MAX_TEXT_VALUE_LENGTH";
    private static final String XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN_KEY = "XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN";

    /**
     * XML parser does not provide a simple way to identify error type.
     * Using patterns to map parser exception to error key and allow message customization.
     */
    private static final Pattern EXCEPTION_PATTERN_MAX_ATTRIBUTES = Pattern.compile(
        ".*Attribute limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_ATTRIBUTE_VALUE_LENGTH = Pattern.compile(
        ".*Maximum attribute size limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_ELEMENTS = Pattern.compile(
        ".*Maximum Element Count limit \\(\\d+\\) Exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_ENTITIES = Pattern.compile(
        ".*Maximum entity expansion count limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_DEPTH = Pattern.compile(
        ".*Maximum Element Depth limit \\(\\d*\\) Exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_ENTITY_DEPTH = Pattern.compile(
        ".*Maximum entity expansion depth limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_CHILD_ELEMENTS = Pattern.compile(
        ".*Maximum Number of Child Elements limit \\(\\d+\\) Exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_LENGTH = Pattern.compile(
        ".*Maximum document characters limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_MAX_TEXT_VALUE_LENGTH = Pattern.compile(
        ".*Text size limit \\(\\d+\\) exceeded.*",
        Pattern.CASE_INSENSITIVE
    );
    private static final Pattern EXCEPTION_PATTERN_EXTERNAL_ENTITY_FORBIDDEN = Pattern.compile(
        ".*Encountered a reference to external entity .* but stream reader has feature \"javax\\.xml\\.stream\\.isSupportingExternalEntities\" disabled.*",
        Pattern.CASE_INSENSITIVE | Pattern.DOTALL
    );

    private static final String EXTERNAL_DTD_FORBIDDEN_MESSAGE = "External DTD subset is not allowed";

    private static final Pattern DOCTYPE_WITH_EMPTY_SYSTEM_ID = Pattern.compile("<!DOCTYPE\\s+[^\\s\\[>]+\\s+SYSTEM\\s*(\"\"|'')");

    private static final byte[] UTF_8_BYTE_ORDER_MARK = { (byte) 0xEF, (byte) 0xBB, (byte) 0xBF };

    private static final int MAX_UTF_8_BYTES_PER_CHARACTER = 3;

    /**
     * Number of hours to keep XMLFactories in cache after the last time it was accessed.
     */
    private static final int CACHE_EXPIRATION_HOURS = 1;

    /**
     * Max number of entries in the cache.
     */
    private static final int CACHE_MAXIMUM_SIZE = 1000;

    private static final Cache<PolicyConfiguration, XMLInputFactory> factories = CacheBuilder
        .newBuilder()
        .maximumSize(CACHE_MAXIMUM_SIZE)
        .expireAfterAccess(Duration.ofHours(CACHE_EXPIRATION_HOURS))
        .build();

    private final XmlThreatProtectionPolicyConfiguration configuration;

    public XmlThreatProtectionPolicy(XmlThreatProtectionPolicyConfiguration configuration) {
        this.configuration = configuration;
    }

    XMLInputFactory getXmlFactory() throws RuntimeException {
        // Factory will be kept in cache until expiration or eviction occurs.
        try {
            return factories.get(
                configuration,
                () -> {
                    XMLInputFactory xmlFactory = new WstxInputFactory() {
                        @Override
                        public synchronized void updateSymbolTable(SymbolTable symbolTable) {
                            // Documents are unrelated, so nothing is shared between them.
                        }
                    };
                    // Same reason, for namespaces and DTDs.
                    xmlFactory.setProperty(XMLInputFactory2.P_INTERN_NS_URIS, false);
                    xmlFactory.setProperty(WstxInputProperties.P_CACHE_DTDS, false);
                    xmlFactory.setXMLResolver(
                        new XMLResolver() {
                            @Override
                            public Object resolveEntity(String publicID, String systemID, String baseURI, String namespace)
                                throws XMLStreamException {
                                // With external entities disabled, the parser rejects them itself and only asks for the external DTD subset.
                                if (!configuration.isAllowExternalEntities()) {
                                    throw new XMLStreamException(EXTERNAL_DTD_FORBIDDEN_MESSAGE);
                                }
                                return InputStream.nullInputStream();
                            }
                        }
                    );
                    xmlFactory.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, configuration.isAllowExternalEntities());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_ATTRIBUTE_SIZE, configuration.getMaxAttributeValueLength());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_TEXT_LENGTH, configuration.getMaxTextValueLength());
                    setXmlFactoryProperty(
                        xmlFactory,
                        WstxInputProperties.P_MAX_ATTRIBUTES_PER_ELEMENT,
                        configuration.getMaxAttributesPerElement()
                    );
                    setXmlFactoryProperty(
                        xmlFactory,
                        WstxInputProperties.P_MAX_CHILDREN_PER_ELEMENT,
                        configuration.getMaxChildrenPerElement()
                    );
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_ELEMENT_COUNT, configuration.getMaxElements());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_ELEMENT_DEPTH, configuration.getMaxDepth());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_ENTITY_COUNT, configuration.getMaxEntities());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_ENTITY_DEPTH, configuration.getMaxEntityDepth());
                    setXmlFactoryProperty(xmlFactory, WstxInputProperties.P_MAX_CHARACTERS, configuration.getMaxLength());

                    return xmlFactory;
                }
            );
        } catch (ExecutionException e) {
            throw new RuntimeException(e);
        }
    }

    @Override
    public String id() {
        return POLICY_ID;
    }

    @Override
    public Completable onRequest(HttpExecutionContext ctx) {
        if (ctx.request().isWebSocket() || !shouldValidate(ctx.request().headers())) {
            return Completable.complete();
        }

        return ctx
            .request()
            .onChunks(chunks ->
                chunks
                    .collect(Buffer::buffer, this::appendWithinMaxLength)
                    .flatMapMaybe(body -> validateBody(ctx, body))
                    .onErrorResumeNext(error -> error instanceof XmlException ? reject(ctx, (XmlException) error) : Maybe.error(error))
                    .toFlowable()
            );
    }

    @Override
    public Completable onMessageRequest(MessageExecutionContext ctx) {
        return messagesNotSupported();
    }

    @Override
    public Completable onMessageResponse(MessageExecutionContext ctx) {
        return messagesNotSupported();
    }

    @OnRequestContent
    public ReadWriteStream<Buffer> onRequestContent(Request request, PolicyChain policyChain) {
        if (shouldValidate(request.headers())) {
            return new BufferedReadWriteStream() {
                Buffer buffer = Buffer.buffer();
                boolean rejected = false;

                @Override
                public SimpleReadWriteStream<Buffer> write(Buffer content) {
                    if (rejected) {
                        return this;
                    }
                    try {
                        appendWithinMaxLength(buffer, content);
                    } catch (XmlException e) {
                        reject(e);
                    }
                    return this;
                }

                @Override
                public void end() {
                    if (rejected) {
                        return;
                    }
                    try {
                        if (buffer.length() > 0) {
                            validateXml(buffer);
                            super.write(buffer);
                        }
                        super.end();
                    } catch (XmlException e) {
                        reject(e);
                    } catch (Exception e) {
                        policyChain.streamFailWith(
                            PolicyResult.failure(HttpStatusCode.INTERNAL_SERVER_ERROR_500, SERVER_ERROR, MediaType.TEXT_PLAIN)
                        );
                    }
                }

                private void reject(XmlException e) {
                    rejected = true;
                    buffer = null;
                    policyChain.streamFailWith(
                        PolicyResult.failure(e.getKey(), HttpStatusCode.BAD_REQUEST_400, BAD_REQUEST, MediaType.TEXT_PLAIN)
                    );
                }
            };
        }
        return null;
    }

    private Maybe<Buffer> validateBody(HttpExecutionContext ctx, Buffer body) throws XmlException {
        if (body.length() == 0) {
            return Maybe.empty();
        }
        try {
            validateXml(body);
            return Maybe.just(body);
        } catch (RuntimeException e) {
            return ctx.interruptBodyWith(
                new ExecutionFailure(HttpStatusCode.INTERNAL_SERVER_ERROR_500).message(SERVER_ERROR).contentType(MediaType.TEXT_PLAIN)
            );
        }
    }

    private static Maybe<Buffer> reject(HttpExecutionContext ctx, XmlException e) {
        return ctx.interruptBodyWith(
            new ExecutionFailure(HttpStatusCode.BAD_REQUEST_400).key(e.getKey()).message(BAD_REQUEST).contentType(MediaType.TEXT_PLAIN)
        );
    }

    private static Completable messagesNotSupported() {
        return Completable.error(new UnsupportedOperationException("Policy " + POLICY_ID + " does not support messages"));
    }

    /**
     * Stops a body as soon as its size alone proves that it exceeds the max length. The limit is in characters, so a body
     * under this size may still be too long: the parser makes the exact check.
     */
    private void appendWithinMaxLength(Buffer body, Buffer chunk) throws XmlException {
        Integer maxLength = configuration.getMaxLength();
        if (
            maxLength != null && maxLength >= 0 && (long) body.length() + chunk.length() > (long) maxLength * MAX_UTF_8_BYTES_PER_CHARACTER
        ) {
            throw new XmlException(XML_THREAT_MAX_LENGTH_KEY, "Maximum document characters limit (" + maxLength + ") exceeded");
        }
        body.appendBuffer(chunk);
    }

    /**
     * The body is validated unless every <code>Content-Type</code> value is a well-formed, non-XML media type.
     * A missing or unparsable <code>Content-Type</code> is validated, so that an undeclared body is never left unchecked.
     */
    private static boolean shouldValidate(HttpHeaders headers) {
        List<String> contentTypes = headers.getAll(HttpHeaderNames.CONTENT_TYPE);
        if (contentTypes == null || contentTypes.isEmpty()) {
            return true;
        }

        return contentTypes
            .stream()
            .anyMatch(contentType -> {
                MediaType mediaType = MediaType.parseMediaType(contentType);
                return mediaType == null || isXml(mediaType);
            });
    }

    /**
     * XML media types are those whose subtype ends with <code>xml</code>, whatever the case: <code>application/xml</code>,
     * <code>text/xml</code>, <code>application/soap+xml</code>, <code>application/x-xml</code>, <code>application/vnd.foo.xml</code>.
     */
    private static boolean isXml(MediaType mediaType) {
        String subtype = mediaType.getSubtype().toLowerCase(Locale.ROOT);
        return subtype.endsWith(XML_SUBTYPE_SUFFIX);
    }

    /**
     * A body is checked as read in UTF-8, then as read in the encoding it declares.
     */
    private void validateXml(Buffer body) throws XmlException {
        String xml = body.toString();
        String declaredEncoding = validateXml(xml);
        if (declaredEncoding != null) {
            String declaredXml = decode(body, declaredEncoding);
            if (declaredXml != null && !declaredXml.equals(xml)) {
                validateXml(declaredXml);
            }
        }
    }

    /**
     * @return <code>null</code> if the encoding does not apply to a body that is valid in UTF-8, like UTF-16 or EBCDIC.
     */
    private static String decode(Buffer body, String encoding) throws XmlException {
        Charset charset;
        try {
            charset = Charset.forName(encoding);
        } catch (IllegalArgumentException e) {
            throw new XmlException(XML_THREAT_DETECTED_KEY, "Unsupported encoding", e);
        }
        if (!"<".equals(new String(new byte[] { '<' }, charset))) {
            return null;
        }
        byte[] bytes = body.getBytes();
        int mark = UTF_8_BYTE_ORDER_MARK.length;
        int start = bytes.length >= mark && Arrays.equals(bytes, 0, mark, UTF_8_BYTE_ORDER_MARK, 0, mark) ? mark : 0;
        return new String(bytes, start, bytes.length - start, charset);
    }

    /**
     * @return the encoding that the document declares, or <code>null</code> if it declares none.
     */
    private String validateXml(String xml) throws XmlException {
        String declaredEncoding = null;
        XMLEventReader xmlEventReader = null;

        try {
            xmlEventReader = getXmlFactory().createXMLEventReader(new StringReader(xml));
            while (xmlEventReader.hasNext()) {
                // Most limits are enforced by the parser, which throws an exception in case of violation.
                XMLEvent event = xmlEventReader.nextEvent();
                if (event.isStartDocument() && ((StartDocument) event).encodingSet()) {
                    declaredEncoding = ((StartDocument) event).getCharacterEncodingScheme();
                } else if (event.isStartElement()) {
                    checkAttributes(event.asStartElement());
                } else if (!configuration.isAllowExternalEntities() && event.getEventType() == XMLStreamConstants.DTD) {
                    rejectEmptySystemId(xml, event);
                }
            }
            return declaredEncoding;
        } catch (XMLStreamException e) {
            throw convert(e);
        } finally {
            if (xmlEventReader != null) {
                try {
                    xmlEventReader.close();
                } catch (Exception ignored) {}
            }
        }
    }

    /**
     * The limits cover all the attributes of an element, including the default ones declared in the DTD.
     */
    private void checkAttributes(StartElement element) throws XmlException {
        checkAttributes(element.getAttributes());
        checkAttributes(element.getNamespaces());
    }

    private void checkAttributes(Iterator<? extends Attribute> attributes) throws XmlException {
        int count = 0;
        while (attributes.hasNext()) {
            if (exceeds(++count, configuration.getMaxAttributesPerElement())) {
                throw new XmlException(XML_THREAT_MAX_ATTRIBUTES_KEY, "Maximum attributes per element exceeded");
            }
            // The parser gives no value for an empty default namespace.
            String value = attributes.next().getValue();
            if (value != null && exceeds(value.length(), configuration.getMaxAttributeValueLength())) {
                throw new XmlException(XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH_KEY, "Maximum attribute value length exceeded");
            }
        }
    }

    private static boolean exceeds(long value, Integer limit) {
        return limit != null && limit >= 0 && value > limit;
    }

    /**
     * The parser treats an empty system identifier as no external DTD at all, and reports it as such, so only the source tells.
     */
    private static void rejectEmptySystemId(String xml, XMLEvent dtd) throws XMLStreamException {
        Matcher matcher = DOCTYPE_WITH_EMPTY_SYSTEM_ID.matcher(xml);
        if (matcher.region(dtd.getLocation().getCharacterOffset(), xml.length()).lookingAt()) {
            throw new XMLStreamException(EXTERNAL_DTD_FORBIDDEN_MESSAGE);
        }
    }

    /**
     * Set factory property checking for <code>null</code> or negative value to be replaced with {@link Integer#MAX_VALUE}.
     *
     * @param property the property name.
     * @param value the corresponding property value.
     */
    private void setXmlFactoryProperty(XMLInputFactory xmlFactory, String property, Integer value) {
        if (value != null && value >= 0) {
            xmlFactory.setProperty(property, value);
        } else {
            xmlFactory.setProperty(property, Integer.MAX_VALUE);
        }
    }

    private static XmlException convert(XMLStreamException xmlStreamException) {
        if (EXCEPTION_PATTERN_MAX_LENGTH.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_LENGTH_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_TEXT_VALUE_LENGTH.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_TEXT_VALUE_LENGTH_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_ATTRIBUTES.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_ATTRIBUTES_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_ATTRIBUTE_VALUE_LENGTH.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_ATTRIBUTE_VALUE_LENGTH_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_ELEMENTS.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_ELEMENTS_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_ENTITIES.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_ENTITIES_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_DEPTH.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_DEPTH_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_ENTITY_DEPTH.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_ENTITY_DEPTH_KEY, xmlStreamException.getMessage());
        }

        if (EXCEPTION_PATTERN_MAX_CHILD_ELEMENTS.matcher(xmlStreamException.getMessage()).matches()) {
            return new XmlException(XML_THREAT_MAX_CHILD_ELEMENTS_KEY, xmlStreamException.getMessage());
        }

        if (
            EXTERNAL_DTD_FORBIDDEN_MESSAGE.equals(xmlStreamException.getMessage()) ||
            EXCEPTION_PATTERN_EXTERNAL_ENTITY_FORBIDDEN.matcher(xmlStreamException.getMessage()).matches()
        ) {
            return new XmlException(XML_THREAT_EXTERNAL_ENTITY_FORBIDDEN_KEY, xmlStreamException.getMessage());
        }

        return new XmlException(XML_THREAT_DETECTED_KEY, xmlStreamException.getMessage());
    }
}
