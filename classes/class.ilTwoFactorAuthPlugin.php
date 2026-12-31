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


public static function translate(ilPlugin $plugin, string $key): string
    {
        $val = $plugin->txt($key);
        if ($val !== '' && !str_starts_with($val, '-')) {
            return $val;
        }

        $prefix = self::PLUGIN_PREFIX;
        $fullKey = $prefix . '_' . $key;

        // 1. ILIAS en query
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

        // ilias_en.lang file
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

        $fallback = $enStrings[$key] ?? $fullKey;
        return $fallback;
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
