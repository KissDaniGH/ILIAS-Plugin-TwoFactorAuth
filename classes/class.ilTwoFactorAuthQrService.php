<?php

declare(strict_types=1);

class ilTwoFactorAuthQrService
{
    /**
     * Lokális SVG QR-kódot generál <img src="data:image/svg+xml;base64,..."> formátumban,
     * vagy null-t ad vissza, ha egyik QR-generátor sem érhető el.
     */
    public function renderQrImageTag(string $payload, int $sizePx = 220): ?string
    {
        $svg = $this->generateWithChillerlan($payload) ?? $this->generateWithTcpdf($payload);
        if ($svg === null) {
            return null;
        }

        $dataUri = 'data:image/svg+xml;base64,' . base64_encode($svg);

        return sprintf(
            '<img src="%s" alt="2FA QR Code" width="%d" height="%d" '
            . 'style="display:block;background:#ffffff;padding:10px;border:1px solid #d0d7de;border-radius:6px;" />',
            htmlspecialchars($dataUri, ENT_QUOTES, 'UTF-8'),
            $sizePx,
            $sizePx
        );
    }

    private function generateWithChillerlan(string $payload): ?string
    {
        $pluginAutoload = dirname(__DIR__) . '/vendor/autoload.php';
        if (is_file($pluginAutoload)) {
            require_once $pluginAutoload;
        }

        if (!class_exists(\chillerlan\QRCode\QRCode::class)) {
            return null;
        }

        // chillerlan/php-qrcode v5.x API
        if (class_exists(\chillerlan\QRCode\Output\QRMarkupSVG::class)) {
            $options = new \chillerlan\QRCode\QROptions();
            $options->outputInterface = \chillerlan\QRCode\Output\QRMarkupSVG::class;
            $options->outputBase64 = false;
            $options->eccLevel = \chillerlan\QRCode\Common\EccLevel::M;
            $options->addQuietzone = true;

            return (string) (new \chillerlan\QRCode\QRCode($options))->render($payload);
        }

        // chillerlan/php-qrcode v4.x kompatibilitás
        if (defined(\chillerlan\QRCode\QRCode::class . '::OUTPUT_MARKUP_SVG')) {
            $options = new \chillerlan\QRCode\QROptions([
                'outputType' => \chillerlan\QRCode\QRCode::OUTPUT_MARKUP_SVG,
                'eccLevel' => \chillerlan\QRCode\QRCode::ECC_M,
                'imageBase64' => false,
                'addQuietzone' => true,
            ]);

            return (string) (new \chillerlan\QRCode\QRCode($options))->render($payload);
        }

        return null;
    }

    private function generateWithTcpdf(string $payload): ?string
    {
        if (!class_exists(\TCPDF2DBarcode::class, false)) {
            $candidates = [
                dirname(__DIR__, 6) . '/libs/composer/vendor/tecnickcom/tcpdf/tcpdf_barcodes_2d.php',
                dirname(__DIR__, 6) . '/vendor/tecnickcom/tcpdf/tcpdf_barcodes_2d.php',
                dirname(__DIR__, 7) . '/vendor/tecnickcom/tcpdf/tcpdf_barcodes_2d.php',
				dirname(__DIR__, 7) . '/vendor/composer/vendor/tecnickcom/tcpdf/tcpdf_barcodes_2d.php',
            ];
            foreach ($candidates as $path) {
                if (is_file($path)) {
                    require_once $path;
                    break;
                }
            }
        }

        if (!class_exists(\TCPDF2DBarcode::class, false)) {
            return null;
        }

        $barcode = new \TCPDF2DBarcode($payload, 'QRCODE,M');
        $svg = $barcode->getBarcodeSVGcode(5, 5, 'black');

        return is_string($svg) && $svg !== '' ? $svg : null;
    }
}
