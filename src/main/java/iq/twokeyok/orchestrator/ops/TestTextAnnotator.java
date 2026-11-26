package iq.twokeyok.orchestrator.ops;

import java.io.ByteArrayOutputStream;
import java.io.IOException;

import org.apache.pdfbox.cos.COSArray;
import org.apache.pdfbox.cos.COSBase;
import org.apache.pdfbox.cos.COSDictionary;
import org.apache.pdfbox.cos.COSName;
import org.apache.pdfbox.pdmodel.PDDocument;
import org.apache.pdfbox.pdmodel.PDPage;
import org.apache.pdfbox.pdmodel.PDResources;
import org.apache.pdfbox.pdmodel.common.PDRectangle;
import org.apache.pdfbox.pdmodel.font.PDType1Font;
import org.apache.pdfbox.pdmodel.interactive.annotation.PDAnnotationWidget;
import org.apache.pdfbox.pdmodel.interactive.form.PDAcroForm;
import org.apache.pdfbox.pdmodel.interactive.form.PDTextField;

/**
 * TEST ONLY. Adds a visible text field to a PDF, as an incremental update.
 *
 * <p>Nothing here signs. The text is written after whatever signatures the
 * document already carries, so each signature's {@code /ByteRange} still covers
 * the bytes it covered before, and a validator reports the document as modified
 * after signing. That report is what this exists to observe.</p>
 *
 * <p>Exposed only when {@code signing.test-endpoints.enabled=true}; see
 * {@link iq.twokeyok.orchestrator.web.TestAnnotationController}.</p>
 */
public final class TestTextAnnotator {

    /**
     * @param text      the value shown in the field
     * @param fieldName name of the new text field; must not clash with an existing one
     * @param pageNo    1-based page number, clamped to the document
     * @param x         lower-left corner in PDF points
     * @param y         lower-left corner in PDF points
     * @param width     field width in PDF points
     * @param height    field height in PDF points
     */
    public record Request(String text, String fieldName, int pageNo,
                          float x, float y, float width, float height) {
    }

    private TestTextAnnotator() {
    }

    public static byte[] annotate(byte[] pdf, Request request) throws IOException {
        try (PDDocument document = PDDocument.load(pdf)) {
            PDAcroForm form = document.getDocumentCatalog().getAcroForm();
            if (form == null) {
                form = new PDAcroForm(document);
                document.getDocumentCatalog().setAcroForm(form);
            }
            PDResources resources = form.getDefaultResources();
            if (resources == null) {
                resources = new PDResources();
                form.setDefaultResources(resources);
            }
            COSName font = resources.add(PDType1Font.HELVETICA);
            String appearance = "/" + font.getName() + " 10 Tf 0 g";
            form.setDefaultAppearance(appearance);
            form.setNeedAppearances(true);

            int pageIndex = Math.max(1, Math.min(request.pageNo(), document.getNumberOfPages())) - 1;
            PDPage page = document.getPage(pageIndex);

            PDTextField field = new PDTextField(form);
            field.setPartialName(request.fieldName());
            field.setDefaultAppearance(appearance);
            field.setValue(request.text());
            PDAnnotationWidget widget = field.getWidgets().get(0);
            widget.setRectangle(new PDRectangle(request.x(), request.y(), request.width(), request.height()));
            widget.setPage(page);
            widget.setPrinted(true);

            // getAnnotations() and getFields() return copies in PDFBox 2; the
            // underlying arrays are what an incremental save writes.
            COSArray annotations = arrayIn(page.getCOSObject(), COSName.ANNOTS);
            annotations.add(widget.getCOSObject());
            COSArray fields = arrayIn(form.getCOSObject(), COSName.FIELDS);
            fields.add(field.getCOSObject());

            document.getDocumentCatalog().getCOSObject().setNeedToBeUpdated(true);
            form.getCOSObject().setNeedToBeUpdated(true);
            fields.setNeedToBeUpdated(true);
            page.getCOSObject().setNeedToBeUpdated(true);
            annotations.setNeedToBeUpdated(true);
            field.getCOSObject().setNeedToBeUpdated(true);

            ByteArrayOutputStream out = new ByteArrayOutputStream(pdf.length + 8192);
            document.saveIncremental(out);
            return out.toByteArray();
        }
    }

    private static COSArray arrayIn(COSDictionary dictionary, COSName key) {
        COSBase existing = dictionary.getDictionaryObject(key);
        if (existing instanceof COSArray array) {
            return array;
        }
        COSArray array = new COSArray();
        dictionary.setItem(key, array);
        return array;
    }
}
