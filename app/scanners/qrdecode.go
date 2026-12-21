package scanners

import (
	"image"
	_ "image/gif" // register GIF decoding for QR images
	_ "image/png" // register PNG decoding for headless screenshots and QR images

	"github.com/izm1chael/mailhook/pipeline"
)

// QR signal tokens shared with the pipeline's QR extraction vocabulary. They
// are ordinary policy signal types (see policy.CanonicalSignalType).
const (
	QRSignalInlineImage     = pipeline.QRSignalInlineImage
	QRSignalDataURI         = pipeline.QRSignalDataURI
	QRSignalInvertedDecoded = pipeline.QRSignalInvertedDecoded
)

// decodeQRImage decodes one QR code from img with the bounded real-world
// retries (inverted colours, rotations, 2x upscale for small images) shared
// with inline MIME and data URI decoding. It returns the payload and the
// variant that succeeded ("" for the unmodified image).
func decodeQRImage(img image.Image) (text, variant string) {
	return pipeline.DecodeQRImage(img, pipeline.QRMaxVariants)
}

// qrVariantSignal maps a decoder variant to the policy token that describes
// it, so a scanner payload can tell policy how the code was recovered.
func qrVariantSignal(variant string) string {
	if variant == "inverted" {
		return QRSignalInvertedDecoded
	}
	return ""
}

// QRURLsFromImageBytes decodes QR URL payloads from one encoded image, for
// example a headless screenshot PNG. It is bounded by the shared image limits
// and never returns an error.
func QRURLsFromImageBytes(raw []byte) []string {
	return pipeline.QRURLsFromImage(raw)
}
