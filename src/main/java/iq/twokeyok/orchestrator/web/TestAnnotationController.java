package iq.twokeyok.orchestrator.web;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import jakarta.servlet.http.HttpServletRequest;

import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.http.ContentDisposition;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import iq.twokeyok.orchestrator.ops.TestTextAnnotator;
import iq.twokeyok.orchestrator.security.CallerContext;

/**
 * TEST ONLY. {@code POST /orchestrator/service/test/annotate} adds a text field to
 * a PDF and returns it. It never signs, and it is not registered at all unless
 * {@code signing.test-endpoints.enabled=true}, so production has no such route.
 *
 * <p>Use it on a document that is already signed to see what a validator says
 * about content added after the signature: the signature itself should still
 * verify, and the document should be reported as modified after signing.</p>
 */
@RestController
@RequestMapping("/service/test")
@ConditionalOnProperty(prefix = "signing.test-endpoints", name = "enabled", havingValue = "true")
public class TestAnnotationController {

    @PostMapping(path = "/annotate",
            consumes = MediaType.MULTIPART_FORM_DATA_VALUE,
            produces = MediaType.APPLICATION_PDF_VALUE)
    public ResponseEntity<byte[]> annotate(
            HttpServletRequest httpRequest,
            @RequestParam("input_file") MultipartFile inputFile,
            @RequestParam("text") String text,
            @RequestParam(value = "field_name", defaultValue = "TestText1") String fieldName,
            @RequestParam(value = "page_no", defaultValue = "1") int pageNo,
            @RequestParam(value = "x", defaultValue = "50") float x,
            @RequestParam(value = "y", defaultValue = "100") float y,
            @RequestParam(value = "width", defaultValue = "200") float width,
            @RequestParam(value = "height", defaultValue = "30") float height) throws IOException {

        CallerContext.require(httpRequest);
        byte[] annotated = TestTextAnnotator.annotate(inputFile.getBytes(),
                new TestTextAnnotator.Request(text, fieldName, pageNo, x, y, width, height));

        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_PDF);
        headers.setContentLength(annotated.length);
        headers.setContentDisposition(ContentDisposition.attachment()
                .filename("annotated-test.pdf", StandardCharsets.UTF_8)
                .build());
        return new ResponseEntity<>(annotated, headers, HttpStatus.OK);
    }
}
