<?php

declare(strict_types=1);

class ilTwoFactorAuthPlugin extends ilUserInterfaceHookPlugin
{
    public const PLUGIN_ID = 'twofa';
    public const PLUGIN_NAME = 'TwoFactorAuth';
    public const PLUGIN_PREFIX = 'ui_uihk';

    public function __construct(
        ilDBInterface $db,
        ilComponentRepositoryWrite $component_repository,
        string $id
    ) {
        parent::__construct($db, $component_repository, $id);
    }

    public function getPluginName(): string
    {
        return self::PLUGIN_NAME;
    }

    public static function getCsrfToken(): string
    {
        $token = (string) ilSession::get('twofa_csrf_token');
        if ($token === '') {
            $token = bin2hex(random_bytes(32));
            ilSession::set('twofa_csrf_token', $token);
        }
        return $token;
    }

    public static function verifyPostCsrfToken(?string $headerToken = null): bool
    {
        if (strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET')) !== 'POST') {
            return false;
        }

        $expected = (string) ilSession::get('twofa_csrf_token');
        if ($expected === '') {
            return false;
        }

        global $DIC;
        $provided = $headerToken ?? '';
        if ($provided === '' && $DIC->http()->wrapper()->post()->has('twofa_csrf')) {
            $provided = $DIC->http()->wrapper()->post()->retrieve(
                'twofa_csrf',
                $DIC->refinery()->kindlyTo()->string()
            );
        }

        return $provided !== '' && hash_equals($expected, $provided);
    }

    /**
     * @param array<string, string> $hiddenFields
     */
    public static function renderPostActionButton(
        string $actionUrl,
        string $label,
        string $btnClass = 'btn btn-default btn-xs',
        ?string $confirmMsg = null,
        array $hiddenFields = []
    ): string {
        $confirmAttr = $confirmMsg !== null
            ? sprintf(' data-twofa-confirm="%s"', htmlspecialchars($confirmMsg, ENT_QUOTES, 'UTF-8'))
            : '';

        $extraInputs = '';
        foreach ($hiddenFields as $name => $value) {
            $extraInputs .= sprintf(
                '<input type="hidden" name="%s" value="%s" />',
                htmlspecialchars((string) $name, ENT_QUOTES, 'UTF-8'),
                htmlspecialchars((string) $value, ENT_QUOTES, 'UTF-8')
            );
        }

        return sprintf(
            '<form method="post" action="%s" style="display:inline-block;margin:0 4px 0 0;">'
            . '<input type="hidden" name="twofa_csrf" value="%s" />'
            . '%s'
            . '<button type="submit" class="%s"%s>%s</button>'
            . '</form>',
            htmlspecialchars($actionUrl, ENT_QUOTES, 'UTF-8'),
            htmlspecialchars(self::getCsrfToken(), ENT_QUOTES, 'UTF-8'),
            $extraInputs,
            htmlspecialchars($btnClass, ENT_QUOTES, 'UTF-8'),
            $confirmAttr,
            htmlspecialchars($label, ENT_QUOTES, 'UTF-8')
        );
    }

    public static function translate(ilPlugin $plugin, string $key): string
    {
        $val = $plugin->txt($key);
        if ($val !== '' && !str_starts_with($val, '-')) {
            return $val;
        }

        $prefix = self::PLUGIN_PREFIX;
        $fullKey = $prefix . '_' . $key;

        static $enLng = null;
        static $enTried = false;
        if (!$enTried) {
            $enTried = true;
            try {
                global $DIC;
                $currentLang = isset($DIC['lng']) ? (string) $DIC->language()->getLangKey() : '';
                if ($currentLang !== 'en'
                    && class_exists(ilLanguageFactory::class)
                    && method_exists(ilLanguageFactory::class, '_getLanguage')
                ) {
                    $candidate = ilLanguageFactory::_getLanguage('en');
                    $candidate->loadLanguageModule($prefix);
                    $enLng = $candidate;
                }
            } catch (Throwable $e) {
                $enLng = null;
            }
        }

        if ($enLng instanceof ilLanguage) {
            $enVal = $enLng->txt($fullKey);
            if ($enVal !== '' && !str_starts_with($enVal, '-')) {
                return $enVal;
            }
        }

        static $enStrings = null;
        if ($enStrings === null) {
            $enStrings = [];
            $enFile = dirname(__DIR__) . '/lang/ilias_en.lang';
            if (is_file($enFile) && is_readable($enFile)) {
                $lines = @file($enFile, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
                if (is_array($lines)) {
                    $started = false;
                    foreach ($lines as $line) {
                        if (trim($line) === '// <!-- language file start -->') {
                            $started = true;
                            continue;
                        }
                        if ($started && str_contains($line, '#:#')) {
                            [$langKey, $langVal] = explode('#:#', $line, 2);
                            $enStrings[trim($langKey)] = rtrim($langVal, "\r");
                        }
                    }
                }
            }
        }

        return $enStrings[$key] ?? $fullKey;
    }

    protected function init(): void
    {
        global $DIC;

        if (isset($DIC['global_screen'])) {
            $this->provider_collection->setModificationProvider(
                new ilTwoFactorAuthLayoutModificationProvider($DIC, $this)
            );
        }
    }

    protected function uninstallCustom(): void
    {
        foreach (['ui_uihk_twofa_rec', 'ui_uihk_twofa_dev', 'ui_uihk_twofa_webauthn'] as $seqTable) {
            if ($this->db->sequenceExists($seqTable)) {
                $this->db->dropSequence($seqTable);
            }
        }

        foreach (['ui_uihk_twofa_rec', 'ui_uihk_twofa_usr', 'ui_uihk_twofa_dev', 'ui_uihk_twofa_webauthn'] as $table) {
            if ($this->db->tableExists($table)) {
                $this->db->dropTable($table);
            }
        }
        (new ilSetting(self::PLUGIN_ID))->deleteAll();
    }
}