<?php

declare(strict_types=1);

/**
 * @ilCtrl_IsCalledBy ilTwoFactorAuthConfigGUI: ilObjComponentSettingsGUI
 */
class ilTwoFactorAuthConfigGUI extends ilPluginConfigGUI
{
    public function performCommand($cmd): void
    {
        $isUsersTab = in_array($cmd, ['showUserReset', 'unlockUser', 'generateBypass', 'resetUserTwoFactor', 'cleanupDatabase'], true);
        $this->setTabs($isUsersTab ? 'users' : 'settings');

        match ($cmd) {
            'save' => $this->save(),
            'showUserReset' => $this->showUserReset(),
            'unlockUser' => $this->unlockUser(),
            'generateBypass' => $this->generateBypass(),
            'resetUserTwoFactor' => $this->resetUserTwoFactor(),
            'cleanupDatabase' => $this->cleanupDatabase(),
            default => $this->configure(),
        };
    }

    private function setTabs(string $activeTab): void
    {
        global $DIC;
        $tabs = $DIC->tabs();
        $ctrl = $DIC->ctrl();

        $tabs->addTab('settings', $this->txt('cfg_tab_settings'), $ctrl->getLinkTarget($this, 'configure'));
        $tabs->addTab('users', $this->txt('cfg_tab_users'), $ctrl->getLinkTarget($this, 'showUserReset'));
        $tabs->activateTab($activeTab);
    }

    private function configure(): void
    {
        global $DIC;
        $DIC->ui()->mainTemplate()->setContent($this->buildForm()->getHTML());
    }

    private function save(): void
    {
        global $DIC;
        $ctrl = $DIC->ctrl();
        $tpl = $DIC->ui()->mainTemplate();

        $form = $this->buildForm();
        $valid = $form->checkInput();

        $enableLogging = (bool) $form->getInput('enable_file_logging');
        $logPath = trim((string) $form->getInput('log_file_path'));

        if ($valid && $enableLogging) {
            $pathItem = $form->getItemByPostVar('log_file_path');
            if ($logPath === '' || str_contains($logPath, "\0") || is_dir($logPath)) {
                $valid = false;
                if ($pathItem instanceof ilFormPropertyGUI) {
                    $pathItem->setAlert($this->txt('cfg_err_log_path_required'));
                }
            } else {
                $isWritable = file_exists($logPath)
                    ? is_writable($logPath)
                    : (is_dir(dirname($logPath)) && is_writable(dirname($logPath)));
                if (!$isWritable) {
                    $valid = false;
                    if ($pathItem instanceof ilFormPropertyGUI) {
                        $pathItem->setAlert($this->txt('cfg_err_log_path_not_writable'));
                    }
                }
            }
        }

        if (!$valid) {
            $form->setValuesByPost();
            $tpl->setOnScreenMessage('failure', $this->txt('cfg_err_form_invalid'), false);
            $tpl->setContent($form->getHTML());
            return;
        }

        $rawWhitelist = (string) $form->getInput('whitelist_logins');
        $whitelistedLogins = preg_split('/[\s,;]+/', $rawWhitelist, -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $arrayInput = static fn ($val): array => is_array($val) ? $val : [];

        ilTwoFactorAuthRepository::fromContainer($DIC)->saveConfig(
            (bool) $form->getInput('enabled'),
            (string) $form->getInput('enforcement_mode'),
            $arrayInput($form->getInput('enforced_roles')),
            $arrayInput($form->getInput('enforced_auth_types')),
            (string) $form->getInput('auth_type_filter_mode'),
            $arrayInput($form->getInput('allowed_auth_types')),
            $whitelistedLogins,
            $arrayInput($form->getInput('whitelist_roles')),
            (string) $form->getInput('issuer'),
            (bool) $form->getInput('allow_webauthn'),
            (bool) $form->getInput('allow_email_otp'),
            (bool) $form->getInput('send_security_emails'),
            $enableLogging,
            $logPath,
            (int) $form->getInput('max_attempts'),
            (int) $form->getInput('lockout_seconds'),
            (int) $form->getInput('trusted_device_days')
        );

        $tpl->setOnScreenMessage('success', $this->txt('msg_config_saved'), true);
        $ctrl->redirect($this, 'configure');
    }

    private function showUserReset(): void
    {
        global $DIC;
        $tpl = $DIC->ui()->mainTemplate();
        $ctrl = $DIC->ctrl();
        $db = $DIC->database();
        $repo = ilTwoFactorAuthRepository::fromContainer($DIC);

        $res = $db->query(
            'SELECT COUNT(*) AS cnt FROM usr_data u '
            . 'LEFT JOIN ui_uihk_twofa_usr t ON t.usr_id = u.usr_id '
            . 'WHERE COALESCE(t.enabled, 0) = 1 '
            . 'OR EXISTS (SELECT 1 FROM ui_uihk_twofa_webauthn w WHERE w.usr_id = u.usr_id)'
        );

        $row = $db->fetchAssoc($res);
        $activeCount = (int) ($row['cnt'] ?? 0);

        $cleanupUrl = $ctrl->getLinkTarget($this, 'cleanupDatabase');
        $html = sprintf(
            '<div class="alert alert-info">%s: <strong>%d</strong>'
            . '<span style="margin-left:16px;"><a class="btn btn-default btn-xs" href="%s">%s</a></span>'
            . '</div>',
            htmlspecialchars($this->txt('cfg_active_users_count'), ENT_QUOTES, 'UTF-8'),
            $activeCount,
            htmlspecialchars($cleanupUrl, ENT_QUOTES, 'UTF-8'),
            htmlspecialchars($this->txt('cfg_cleanup_btn'), ENT_QUOTES, 'UTF-8')
        );

        $freshBypass = ilSession::get('twofa_admin_bypass_info');
        if (is_array($freshBypass) && !empty($freshBypass['code'])) {
            ilSession::clear('twofa_admin_bypass_info');
            $html .= sprintf(
                '<div class="alert alert-warning"><strong>%s (%s):</strong> <code>%s</code> (%s)</div>',
                htmlspecialchars($this->txt('cfg_bypass_generated_title'), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars((string) $freshBypass['login'], ENT_QUOTES, 'UTF-8'),
                htmlspecialchars((string) $freshBypass['code'], ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($this->txt('cfg_bypass_ttl_hint'), ENT_QUOTES, 'UTF-8')
            );
        }

        $search = $this->readParam('search_query');
        $searchForm = new ilPropertyFormGUI();
        $searchForm->setFormAction($ctrl->getFormAction($this, 'showUserReset'));
        $searchForm->setTitle($this->txt('cfg_user_search_title'));
        $qInput = new ilTextInputGUI($this->txt('cfg_user_search_label'), 'search_query');
        $qInput->setValue($search);
        $searchForm->addItem($qInput);
        $searchForm->addCommandButton('showUserReset', $this->txt('cfg_search_btn'));
        $html .= $searchForm->getHTML();

        $users = $repo->searchUsersForAdmin($search, 100);
        if ($users === []) {
            $tpl->setContent($html . '<p>' . htmlspecialchars($this->txt('cfg_no_users_found'), ENT_QUOTES, 'UTF-8') . '</p>');
            return;
        }

        $now = time();
        $html .= '<table class="table table-striped table-bordered"><thead><tr>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_login'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_name'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_auth_type'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_status'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_lock'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '<th>' . htmlspecialchars($this->txt('cfg_col_actions'), ENT_QUOTES, 'UTF-8') . '</th>'
            . '</tr></thead><tbody>';

        foreach ($users as $u) {
            $uid = (int) $u['usr_id'];
            $login = (string) $u['login'];
            $isEnabled = (int) $u['enabled'] === 1 || (int) ($u['webauthn_cnt'] ?? 0) > 0;
            $lockedUntil = (int) $u['locked_until'];
            $isLocked = $lockedUntil > $now;
            $resolvedAuthMode = $repo->resolveAuthMode((string) ($u['auth_mode'] ?? ''));

            $statusBadge = $isEnabled
                ? '<span class="label label-success">' . htmlspecialchars($this->txt('status_enabled'), ENT_QUOTES, 'UTF-8') . '</span>'
                : '<span class="label label-default">' . htmlspecialchars($this->txt('status_disabled'), ENT_QUOTES, 'UTF-8') . '</span>';

            if ($repo->isWhitelistedUser($uid, null, $login)) {
                $statusBadge .= ' <span class="label label-info">' . htmlspecialchars($this->txt('cfg_whitelist_badge'), ENT_QUOTES, 'UTF-8') . '</span>';
            }

            $lockText = $isLocked
                ? '<span class="label label-danger">' . sprintf($this->txt('cfg_locked_sec'), $lockedUntil - $now) . '</span>'
                : '-';

            $ctrl->setParameter($this, 'target_usr_id', $uid);
            $unlockUrl = $ctrl->getLinkTarget($this, 'unlockUser');
            $bypassUrl = $ctrl->getLinkTarget($this, 'generateBypass');
            $resetUrl = $ctrl->getLinkTarget($this, 'resetUserTwoFactor');
            $ctrl->setParameter($this, 'target_usr_id', null);

            $actions = '';
            if ($isLocked || (int) $u['failed_attempts'] > 0) {
                $actions .= sprintf(
                    '<a class="btn btn-default btn-xs" href="%s">%s</a> ',
                    htmlspecialchars($unlockUrl, ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($this->txt('cfg_unlock_btn'), ENT_QUOTES, 'UTF-8')
                );
            }
            if ($isEnabled) {
                $actions .= sprintf(
                    '<a class="btn btn-info btn-xs" href="%s">%s</a> ',
                    htmlspecialchars($bypassUrl, ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($this->txt('cfg_bypass_btn'), ENT_QUOTES, 'UTF-8')
                );
                $confirmMsg = sprintf($this->txt('cfg_confirm_user_reset'), $login);
                $actions .= sprintf(
                    '<a class="btn btn-danger btn-xs" href="%s" data-twofa-confirm="%s">%s</a>',
                    htmlspecialchars($resetUrl, ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($confirmMsg, ENT_QUOTES, 'UTF-8'),
                    htmlspecialchars($this->txt('cfg_user_reset_btn'), ENT_QUOTES, 'UTF-8')
                );
            }

            $html .= sprintf(
                '<tr><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td><td>%s</td></tr>',
                htmlspecialchars($login, ENT_QUOTES, 'UTF-8'),
                htmlspecialchars(trim((string) $u['firstname'] . ' ' . (string) $u['lastname']), ENT_QUOTES, 'UTF-8'),
                htmlspecialchars($resolvedAuthMode, ENT_QUOTES, 'UTF-8'),
                $statusBadge,
                $lockText,
                $actions !== '' ? $actions : '-'
            );
        }

        $tpl->addOnLoadCode(
            "document.addEventListener('click', function (e) {"
            . " var el = e.target.closest('a[data-twofa-confirm]');"
            . " if (el && !window.confirm(el.getAttribute('data-twofa-confirm'))) { e.preventDefault(); }"
            . "});"
        );

        $tpl->setContent($html . '</tbody></table>');
    }

    private function unlockUser(): void
    {
        global $DIC;
        $userId = $this->getTargetUserId();
        if ($userId > 0) {
            ilTwoFactorAuthRepository::fromContainer($DIC)->unlockUser($userId);
            $DIC->ui()->mainTemplate()->setOnScreenMessage('success', $this->txt('cfg_msg_unlocked'), true);
        }
        $DIC->ctrl()->redirect($this, 'showUserReset');
    }

    private function generateBypass(): void
    {
        global $DIC;
        $userId = $this->getTargetUserId();
        if ($userId > 0) {
            ilSession::set('twofa_admin_bypass_info', [
                'login' => ilObjUser::_lookupLogin($userId),
                'code' => ilTwoFactorAuthRepository::fromContainer($DIC)->generateBypassCode($userId, 900),
            ]);
        }
        $DIC->ctrl()->redirect($this, 'showUserReset');
    }

    private function resetUserTwoFactor(): void
    {
        global $DIC;
        $userId = $this->getTargetUserId();
        if ($userId > 0) {
            $repo = ilTwoFactorAuthRepository::fromContainer($DIC);
			$repo->disableAllTwoFactorForUser($userId);
            ilTwoFactorAuthNotificationService::fromContainer($DIC, $this->getPluginObject(), $repo)
                ->handleSecurityEvent($userId, 'admin_reset');
            $DIC->ui()->mainTemplate()->setOnScreenMessage('success', $this->txt('cfg_msg_user_reset_ok_generic'), true);
        }
        $DIC->ctrl()->redirect($this, 'showUserReset');
    }

    private function cleanupDatabase(): void
    {
        global $DIC;
        $stats = ilTwoFactorAuthRepository::fromContainer($DIC)->cleanupExpiredData();
        $DIC->ui()->mainTemplate()->setOnScreenMessage(
            'success',
            sprintf(
                $this->txt('cfg_cleanup_msg_ok'),
                $stats['deleted_devices'],
                $stats['deleted_codes'],
                $stats['deleted_users'],
                $stats['cleared_fields']
            ),
            true
        );
        $DIC->ctrl()->redirect($this, 'showUserReset');
    }


    private function getTargetUserId(): int
    {
        global $DIC;
        return $DIC->http()->wrapper()->query()->has('target_usr_id')
            ? $DIC->http()->wrapper()->query()->retrieve('target_usr_id', $DIC->refinery()->kindlyTo()->int())
            : 0;
    }

    private function readParam(string $name): string
    {
        global $DIC;
        if ($DIC->http()->wrapper()->post()->has($name)) {
            return trim($DIC->http()->wrapper()->post()->retrieve($name, $DIC->refinery()->kindlyTo()->string()));
        }
        if ($DIC->http()->wrapper()->query()->has($name)) {
            return trim($DIC->http()->wrapper()->query()->retrieve($name, $DIC->refinery()->kindlyTo()->string()));
        }
        return '';
    }

    private function buildForm(): ilPropertyFormGUI
    {
        global $DIC;
        $ctrl = $DIC->ctrl();
        $repo = ilTwoFactorAuthRepository::fromContainer($DIC);
        $authModes = $repo->getAvailableAuthModes($this->txt('auth_mode_local'));

        $globalRoles = [];
        foreach ($DIC->rbac()->review()->getGlobalRoles() as $roleId) {
            if ((int) $roleId !== ANONYMOUS_ROLE_ID) {
                $globalRoles[(int) $roleId] = ilObject::_lookupTitle((int) $roleId);
            }
        }

        $form = new ilPropertyFormGUI();
        $form->setFormAction($ctrl->getFormAction($this, 'save'));
        $form->setTitle($this->txt('cfg_title'));

        $enabled = new ilCheckboxInputGUI($this->txt('cfg_enabled'), 'enabled');
        $enabled->setChecked($repo->isGloballyEnabled());
        $form->addItem($enabled);

        $authFilter = new ilRadioGroupInputGUI($this->txt('cfg_auth_type_filter'), 'auth_type_filter_mode');
        $authFilter->setValue($repo->getAuthTypeFilterMode());
        $authFilter->addOption(new ilRadioOption($this->txt('cfg_auth_filter_all'), ilTwoFactorAuthRepository::AUTH_FILTER_ALL));

        $selectedLoginOption = new ilRadioOption($this->txt('cfg_auth_filter_selected'), ilTwoFactorAuthRepository::AUTH_FILTER_SELECTED);
        $allowedAuthSelect = new ilCheckboxGroupInputGUI($this->txt('cfg_allowed_auth_types'), 'allowed_auth_types');
        foreach ($authModes as $modeKey => $modeLabel) {
            $allowedAuthSelect->addOption(new ilCheckboxOption($modeLabel, $modeKey));
        }
        $allowedAuthSelect->setValue($repo->getAllowedAuthTypes());
        $selectedLoginOption->addSubItem($allowedAuthSelect);
        $authFilter->addOption($selectedLoginOption);
        $form->addItem($authFilter);

        $mode = new ilRadioGroupInputGUI($this->txt('cfg_mode'), 'enforcement_mode');
        $mode->setValue($repo->getEnforcementMode());
        $mode->addOption(new ilRadioOption($this->txt('cfg_mode_optional'), ilTwoFactorAuthRepository::MODE_OPTIONAL));

        $rulesOption = new ilRadioOption($this->txt('cfg_mode_roles_or_login'), ilTwoFactorAuthRepository::MODE_ROLES_OR_AUTH_TYPES);

        $rolesSelect = new ilCheckboxGroupInputGUI($this->txt('cfg_enforced_roles'), 'enforced_roles');
        foreach ($globalRoles as $roleId => $roleTitle) {
            $rolesSelect->addOption(new ilCheckboxOption($roleTitle, (string) $roleId));
        }
        $rolesSelect->setValue(array_map('strval', $repo->getEnforcedRoleIds()));
        $rulesOption->addSubItem($rolesSelect);

        $enforcedAuthSelect = new ilCheckboxGroupInputGUI($this->txt('cfg_enforced_auth_types'), 'enforced_auth_types');
        foreach ($authModes as $modeKey => $modeLabel) {
            $enforcedAuthSelect->addOption(new ilCheckboxOption($modeLabel, $modeKey));
        }
        $enforcedAuthSelect->setValue($repo->getEnforcedAuthTypes());
        $rulesOption->addSubItem($enforcedAuthSelect);

        $mode->addOption($rulesOption);
        $mode->addOption(new ilRadioOption($this->txt('cfg_mode_all'), ilTwoFactorAuthRepository::MODE_ALL));
        $form->addItem($mode);

        $whitelistLogins = new ilTextAreaInputGUI($this->txt('cfg_whitelist_logins'), 'whitelist_logins');
        $whitelistLogins->setRows(3);
        $whitelistLogins->setInfo($this->txt('cfg_whitelist_logins_info'));
        $whitelistLogins->setValue(implode(', ', $repo->getWhitelistedLogins()));
        $form->addItem($whitelistLogins);

        $whitelistRoles = new ilCheckboxGroupInputGUI($this->txt('cfg_whitelist_roles'), 'whitelist_roles');
        foreach ($globalRoles as $roleId => $roleTitle) {
            $whitelistRoles->addOption(new ilCheckboxOption($roleTitle, (string) $roleId));
        }
        $whitelistRoles->setInfo($this->txt('cfg_whitelist_roles_info'));
        $whitelistRoles->setValue(array_map('strval', $repo->getWhitelistedRoleIds()));
        $form->addItem($whitelistRoles);

        $issuer = new ilTextInputGUI($this->txt('cfg_issuer'), 'issuer');
        $issuer->setRequired(true);
        $issuer->setValue($repo->getIssuer());
        $form->addItem($issuer);

        $webauthn = new ilCheckboxInputGUI($this->txt('cfg_allow_webauthn'), 'allow_webauthn');
        $webauthn->setInfo($this->txt('cfg_allow_webauthn_info'));
        $webauthn->setChecked($repo->isWebAuthnAllowed());
        $form->addItem($webauthn);

        $emailOtp = new ilCheckboxInputGUI($this->txt('cfg_allow_email_otp'), 'allow_email_otp');
        $emailOtp->setChecked($repo->isEmailOtpAllowed());
        $form->addItem($emailOtp);

        $secEmails = new ilCheckboxInputGUI($this->txt('cfg_send_security_emails'), 'send_security_emails');
        $secEmails->setChecked($repo->isSecurityEmailsEnabled());
        $form->addItem($secEmails);

        $fileLogging = new ilCheckboxInputGUI($this->txt('cfg_enable_file_logging'), 'enable_file_logging');
        $fileLogging->setChecked($repo->isFileLoggingEnabled());

        $logPath = new ilTextInputGUI($this->txt('cfg_log_file_path'), 'log_file_path');
        $logPath->setInfo($this->txt('cfg_log_file_path_info'));
        $logPath->setValue($repo->getLogFilePath());
        $fileLogging->addSubItem($logPath);
        $form->addItem($fileLogging);

        $maxAttempts = new ilNumberInputGUI($this->txt('cfg_max_attempts'), 'max_attempts');
        $maxAttempts->setMinValue(3);
        $maxAttempts->setValue((string) $repo->getMaxAttempts());
        $form->addItem($maxAttempts);

        $lockout = new ilNumberInputGUI($this->txt('cfg_lockout_seconds'), 'lockout_seconds');
        $lockout->setMinValue(60);
        $lockout->setValue((string) $repo->getLockoutSeconds());
        $form->addItem($lockout);

        $trustedDays = new ilNumberInputGUI($this->txt('cfg_trusted_device_days'), 'trusted_device_days');
        $trustedDays->setMinValue(0);
        $trustedDays->setMaxValue(90);
        $trustedDays->setValue((string) $repo->getTrustedDeviceDays());
        $form->addItem($trustedDays);

        $form->addCommandButton('save', $this->txt('cfg_save'));
        return $form;
    }

    private function txt(string $key): string
    {
        return ilTwoFactorAuthPlugin::translate($this->getPluginObject(), $key);
    }
}
