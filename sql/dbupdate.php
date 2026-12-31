<#1>
<?php
global $DIC;
$ilDB = $DIC->database();

if (!$ilDB->tableExists('ui_uihk_twofa_usr')) {
    $fields = [
        'usr_id' => [
            'type' => 'integer',
            'length' => 4,
            'notnull' => true,
        ],
        'enabled' => [
            'type' => 'integer',
            'length' => 1,
            'notnull' => true,
            'default' => 0,
        ],
        'totp_secret' => [
            'type' => 'text',
            'length' => 512,
            'notnull' => false,
        ],
        'last_timestep' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'email_otp_hash' => [
            'type' => 'text',
            'length' => 255,
            'notnull' => false,
        ],
        'email_otp_expires' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'email_otp_last_sent' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'email_otp_window_start' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'email_otp_sent_count' => [
            'type' => 'integer',
            'length' => 4,
            'notnull' => true,
            'default' => 0,
        ],
        'bypass_hash' => [
            'type' => 'text',
            'length' => 255,
            'notnull' => false,
        ],
        'bypass_expires' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'failed_attempts' => [
            'type' => 'integer',
            'length' => 4,
            'notnull' => true,
            'default' => 0,
        ],
        'locked_until' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'updated_at' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'notify_login_success' => [
            'type' => 'integer',
            'length' => 1,
            'notnull' => true,
            'default' => 0
        ],
        'notify_login_failed'  => [
            'type' => 'integer',
            'length' => 1,
            'notnull' => true,
            'default' => 0
        ],
    ];
    $ilDB->createTable('ui_uihk_twofa_usr', $fields);
    $ilDB->addPrimaryKey('ui_uihk_twofa_usr', ['usr_id']);
}

if (!$ilDB->tableExists('ui_uihk_twofa_rec')) {
    $fields = [
        'id' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
        ],
        'usr_id' => [
            'type' => 'integer',
            'length' => 4,
            'notnull' => true,
        ],
        'code_hash' => [
            'type' => 'text',
            'length' => 255,
            'notnull' => true,
        ],
        'used_at' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
    ];
    $ilDB->createTable('ui_uihk_twofa_rec', $fields);
    $ilDB->addPrimaryKey('ui_uihk_twofa_rec', ['id']);
    $ilDB->createSequence('ui_uihk_twofa_rec');
    $ilDB->addIndex('ui_uihk_twofa_rec', ['usr_id'], 'i1');
}

if (!$ilDB->tableExists('ui_uihk_twofa_dev')) {
    $fields = [
        'id' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
        ],
        'usr_id' => [
            'type' => 'integer',
            'length' => 4,
            'notnull' => true,
        ],
        'selector' => [
            'type' => 'text',
            'length' => 64,
            'notnull' => true,
        ],
        'token_hash' => [
            'type' => 'text',
            'length' => 255,
            'notnull' => true,
        ],
        'user_agent' => [
            'type' => 'text',
            'length' => 255,
            'notnull' => false,
        ],
        'ip_address' => [
            'type' => 'text',
            'length' => 64,
            'notnull' => false,
        ],
        'expires_at' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
        'created_at' => [
            'type' => 'integer',
            'length' => 8,
            'notnull' => true,
            'default' => 0,
        ],
    ];
    $ilDB->createTable('ui_uihk_twofa_dev', $fields);
    $ilDB->addPrimaryKey('ui_uihk_twofa_dev', ['id']);
    $ilDB->createSequence('ui_uihk_twofa_dev');
    $ilDB->addIndex('ui_uihk_twofa_dev', ['usr_id'], 'i1');
    $ilDB->addIndex('ui_uihk_twofa_dev', ['selector'], 'i2');
}

if (!$ilDB->tableExists('ui_uihk_twofa_webauthn')) {
    $fields = [
        'id' => ['type' => 'integer', 'length' => 8, 'notnull' => true],
        'usr_id' => ['type' => 'integer', 'length' => 4, 'notnull' => true],
        'credential_id' => ['type' => 'text', 'length' => 512, 'notnull' => true],
        'credential_hash' => ['type' => 'text', 'length' => 64, 'notnull' => true],
        'public_key' => ['type' => 'clob', 'notnull' => true],
        'sign_count' => ['type' => 'integer', 'length' => 8, 'notnull' => true, 'default' => 0],
        'device_label' => ['type' => 'text', 'length' => 128, 'notnull' => false],
        'created_at' => ['type' => 'integer', 'length' => 8, 'notnull' => true, 'default' => 0],
        'last_used_at' => ['type' => 'integer', 'length' => 8, 'notnull' => true, 'default' => 0],
    ];
    $ilDB->createTable('ui_uihk_twofa_webauthn', $fields);
    $ilDB->addPrimaryKey('ui_uihk_twofa_webauthn', ['id']);
    $ilDB->createSequence('ui_uihk_twofa_webauthn');
    $ilDB->addIndex('ui_uihk_twofa_webauthn', ['usr_id'], 'i1');
    $ilDB->addIndex('ui_uihk_twofa_webauthn', ['credential_hash'], 'i2');
}
?>