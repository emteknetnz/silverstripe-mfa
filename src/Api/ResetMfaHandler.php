<?php

namespace SilverStripe\MFA\Api;

use Exception;
use SilverStripe\Admin\Api\ApiContext;
use SilverStripe\Admin\Api\ApiException;
use SilverStripe\Control\Controller;
use SilverStripe\Control\Email\Email;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;

/**
 * Action reset-mfa on a member: sends the member an account reset email,
 * as SecurityAdminExtension::sendResetEmail() does.
 */
class ResetMfaHandler
{
    use Injectable;

    public function handle(ApiContext $context, array $data): void
    {
        /** @var Member $member */
        $member = $context->getRecord();
        $token = $member->generateAccountResetTokenAndStoreHash();
        $link = Controller::join_links(Security::singleton()->Link('resetaccount'), "?m={$member->ID}&t={$token}");
        try {
            Email::create()
                ->setHTMLTemplate('SilverStripe\\MFA\\Email\\AccountReset')
                ->setData($member)
                ->setSubject(_t(__CLASS__ . '.ACCOUNT_RESET_EMAIL_SUBJECT', 'Reset your account'))
                ->addData('AccountResetLink', $link)
                ->addData('Member', $member)
                ->setTo($member->Email)
                ->send();
        } catch (Exception) {
            throw new ApiException(500, 'action_failed', 'The reset email could not be sent.');
        }
    }
}
