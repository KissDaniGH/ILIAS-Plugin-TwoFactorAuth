<?php

declare(strict_types=1);

use ILIAS\Data\URI;
use ILIAS\GlobalScreen\Scope\Layout\Factory\MetaBarModification;
use ILIAS\GlobalScreen\Scope\Layout\Provider\AbstractModificationPluginProvider;
use ILIAS\GlobalScreen\ScreenContext\Stack\CalledContexts;
use ILIAS\GlobalScreen\ScreenContext\Stack\ContextCollection;
use ILIAS\UI\Component\Button\Bulky as BulkyButton;
use ILIAS\UI\Component\Link\Bulky as BulkyLink;
use ILIAS\UI\Component\MainControls\MetaBar as UIMetaBar;
use ILIAS\UI\Component\MainControls\Slate\Combined;
use ILIAS\UI\Component\Symbol\Avatar\Avatar;

class ilTwoFactorAuthLayoutModificationProvider extends AbstractModificationPluginProvider
{
    public function isInterestedInContexts(): ContextCollection
    {
        return $this->context_collection->main();
    }

    public function getMetaBarModification(CalledContexts $screen_context_stack): ?MetaBarModification
    {
        if (!isset($this->dic['ilUser'], $this->dic['ilDB'], $this->dic['rbacreview'])) {
            return null;
        }

        $user = $this->dic->user();
        if ($user->isAnonymous() || (int) $user->getId() === ANONYMOUS_USER_ID) {
            return null;
        }

        $repo = ilTwoFactorAuthRepository::fromContainer($this->dic);
        if (!$repo->isTwoFactorAllowedForUser((int) $user->getId(), $user)) {
            return null;
        }

        return $this->dic->globalScreen()->layout()->factory()->metabar()
            ->withHighPriority()
            ->withModification(
                function (?UIMetaBar $current): ?UIMetaBar {
                    if ($current === null) {
                        return null;
                    }

                    $ui = $this->dic->ui()->factory();
                    $title = $this->txt('tab_twofa');

                    $twoFaEntry = $ui->button()->bulky(
                        $ui->symbol()->icon()->standard('usr', $title),
                        $title,
                        $this->dic->ctrl()->getLinkTargetByClass(
                            [ilUIPluginRouterGUI::class, ilTwoFactorAuthGUI::class],
                            'showSettings'
                        )
                    );

                    $newMetaBar = $current->withClearedEntries();
                    foreach ($current->getEntries() as $id => $entry) {
                        if ($entry instanceof Combined && $this->isUserAvatarSlate($entry)) {
                            $entry = $this->prependEntry($entry, $twoFaEntry);
                        }
                        $newMetaBar = $newMetaBar->withAdditionalEntry((string) $id, $entry);
                    }

                    return $newMetaBar;
                }
            );
    }

    private function prependEntry(Combined $slate, BulkyButton $twoFaEntry): Combined
    {
        $ui = $this->dic->ui()->factory();
        $rebuilt = $ui->mainControls()->slate()->combined($slate->getName(), $slate->getSymbol());

        if (method_exists($slate, 'getEngaged') && method_exists($rebuilt, 'withEngaged') && $slate->getEngaged()) {
            $rebuilt = $rebuilt->withEngaged(true);
        }
        if (method_exists($slate, 'getAriaRole') && method_exists($rebuilt, 'withAriaRole') && $slate->getAriaRole() !== null) {
            $rebuilt = $rebuilt->withAriaRole($slate->getAriaRole());
        }

        $rebuilt = $rebuilt->withAdditionalEntry($twoFaEntry);
        foreach ($slate->getContents() as $child) {
            $rebuilt = $rebuilt->withAdditionalEntry($child);
        }

        return $rebuilt;
    }

    private function isUserAvatarSlate(Combined $slate): bool
    {
        if (method_exists($slate, 'getSymbol') && $slate->getSymbol() instanceof Avatar) {
            return true;
        }

        foreach ($slate->getContents() as $content) {
            if ($content instanceof BulkyButton || $content instanceof BulkyLink) {
                $action = $content->getAction();
                if (is_string($action) || $action instanceof URI) {
                    $actionStr = (string) $action;
                    if (
                        str_contains($actionStr, 'logout.php')
                        || str_contains($actionStr, 'jumpToProfile')
                        || str_contains($actionStr, 'jumpToSettings')
                        || str_contains($actionStr, 'PersonalSettings')
                    ) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function txt(string $key): string
    {
        return ilTwoFactorAuthPlugin::translate($this->plugin, $key);
    }
}