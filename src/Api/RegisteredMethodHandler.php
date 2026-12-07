<?php

namespace SilverStripe\MFA\Api;

use SilverStripe\Admin\Api\ApiController;
use SilverStripe\Admin\Api\ApiException;
use SilverStripe\Admin\Api\RecordResolver;
use SilverStripe\Admin\Api\ResourceHandler;
use SilverStripe\Control\HTTPRequest;
use SilverStripe\Control\HTTPResponse;
use SilverStripe\Core\Injector\Injectable;
use SilverStripe\Core\Injector\Injector;
use SilverStripe\MFA\Extension\MemberExtension;
use SilverStripe\MFA\Method\MethodInterface;
use SilverStripe\MFA\Model\RegisteredMethod;
use SilverStripe\MFA\Service\MethodRegistry;
use SilverStripe\MFA\Service\RegisteredMethodManager;
use SilverStripe\MFA\Store\StoreInterface;
use SilverStripe\ORM\DataObject;
use SilverStripe\Security\Member;
use SilverStripe\Security\Security;
use SilverStripe\Security\SudoMode\SudoModeServiceInterface;

/**
 * Serves /admin/api/mfa/registered-methods. RegisteredMethod is on the deny list because its Data holds the
 * method's secret, so no reply of this handler holds Data.
 */
class RegisteredMethodHandler implements ResourceHandler
{
    use Injectable;

    public function handleApiRequest(HTTPRequest $request, string $rest, ApiController $controller): HTTPResponse
    {
        $httpMethod = $request->httpMethod();
        if ($httpMethod === 'GET' && $rest === '') {
            return $controller->jsonSuccess(200, $this->list($request))->addHeader('Cache-Control', 'private');
        }
        if ($httpMethod === 'POST' && $rest === ':start-registration') {
            $this->assertSudoMode($request);
            return $controller->jsonSuccess(200, $this->startRegistration($request, $controller));
        }
        if ($httpMethod === 'POST' && $rest === ':finish-registration') {
            $this->assertSudoMode($request);
            return $controller->jsonSuccess(201, $this->finishRegistration($request, $controller));
        }
        if ($httpMethod === 'DELETE' && preg_match('/^[1-9][0-9]*$/', $rest)) {
            $this->assertSudoMode($request);
            $this->remove($rest);
            return $controller->jsonSuccess(204);
        }
        if ($httpMethod === 'POST' && preg_match('/^([1-9][0-9]*):set-default$/', $rest, $matches)) {
            $this->assertSudoMode($request);
            return $controller->jsonSuccess(200, $this->setDefault($matches[1]));
        }
        throw RecordResolver::singleton()->createNotFound();
    }

    /**
     * @return array{items: array, total: int, limit: int, offset: int}
     */
    private function list(HTTPRequest $request): array
    {
        $this->getCurrentUser();
        $filter = $request->getVar('filter');
        $memberID = is_array($filter) ? ($filter['MemberID'] ?? null) : null;
        if (!is_string($memberID) || !preg_match('/^[1-9][0-9]*$/', $memberID) || count($filter) !== 1) {
            throw new ApiException(400, 'invalid_filter', 'The list needs filter[MemberID] with a member ID.');
        }
        /** @var Member&MemberExtension|null $owner */
        $owner = DataObject::get(Member::class)->byID($memberID);
        $items = [];
        if ($owner && $owner->currentUserCanViewMFAConfig()) {
            foreach ($owner->RegisteredMFAMethods() as $registeredMethod) {
                $items[] = $this->representMethod($owner, $registeredMethod);
            }
        }
        $total = count($items);
        return ['items' => $items, 'total' => $total, 'limit' => $total, 'offset' => 0];
    }

    private function startRegistration(HTTPRequest $request, ApiController $controller): array
    {
        $member = $this->getCurrentUser();
        $method = $this->findMethod($controller->parseJsonBody($request));
        $store = Injector::inst()->create(StoreInterface::class, $member);
        $store->setMethod($method->getURLSegment());
        $data = $method->getRegisterHandler()->start($store);
        $store->save($request);
        return ['method' => $method->getURLSegment(), 'data' => $data];
    }

    private function finishRegistration(HTTPRequest $request, ApiController $controller): array
    {
        $member = $this->getCurrentUser();
        $method = $this->findMethod($controller->parseJsonBody($request));
        $spec = Injector::inst()->getServiceSpec(StoreInterface::class);
        $store = call_user_func([is_string($spec) ? $spec : $spec['class'], 'load'], $request);
        if (!$store || $store->getMethod() !== $method->getURLSegment()) {
            throw new ApiException(409, 'no_registration', 'No registration is in progress for this method.');
        }
        // The TOTP register handler reads the code from the raw body of this request
        $result = $method->getRegisterHandler()->register($request, $store);
        if (!$result->isSuccessful()) {
            throw new ApiException(422, 'validation_failed', $result->getMessage(), 'code');
        }
        RegisteredMethodManager::singleton()->registerForMember($member, $method, $result->getContext());
        call_user_func([get_class($store), 'clear'], $request);
        $fresh = DataObject::get(Member::class)->byID($member->ID);
        return $this->representMethod($fresh, RegisteredMethodManager::singleton()->getFromMember($fresh, $method));
    }

    private function remove(string $id): void
    {
        $member = $this->getCurrentUser();
        $registeredMethod = $this->findOwnMethod($member, $id);
        $manager = RegisteredMethodManager::singleton();
        if (!$manager->canRemoveMethod($member, $registeredMethod->getMethod())) {
            throw new ApiException(409, 'method_required', 'MFA is required, so the last method cannot be removed.');
        }
        $manager->deleteFromMember($member, $registeredMethod->getMethod());
    }

    private function setDefault(string $id): array
    {
        $member = $this->getCurrentUser();
        $registeredMethod = $this->findOwnMethod($member, $id);
        $member->setDefaultRegisteredMethod($registeredMethod);
        $member->write();
        return $this->representMethod($member, $registeredMethod);
    }

    /**
     * A method of another member gives the same 404 as a missing one, so IDs cannot be scanned.
     *
     * @return Member&MemberExtension
     */
    private function findOwnMethod(Member $member, string $id): RegisteredMethod
    {
        $registeredMethod = RegisteredMethod::get()->byID($id);
        if (!$registeredMethod || (string) $registeredMethod->MemberID !== (string) $member->ID) {
            throw RecordResolver::singleton()->createNotFound();
        }
        return $registeredMethod;
    }

    private function findMethod(array $body): MethodInterface
    {
        $segment = $body['method'] ?? null;
        $method = is_string($segment) ? MethodRegistry::singleton()->getMethodByURLSegment($segment) : null;
        if (!$method) {
            throw new ApiException(422, 'validation_failed', 'The method is missing or not available.', 'method');
        }
        return $method;
    }

    private function assertSudoMode(HTTPRequest $request): void
    {
        if (!Injector::inst()->get(SudoModeServiceInterface::class)->check($request->getSession())) {
            throw new ApiException(403, 'sudo_required', 'Sudo mode must be active for this change.');
        }
    }

    /**
     * @return Member&MemberExtension
     */
    private function getCurrentUser(): Member
    {
        $member = Security::getCurrentUser();
        if (!$member) {
            throw new ApiException(401, 'unauthenticated', 'You must be logged in to use the admin API.');
        }
        return $member;
    }

    private function representMethod(Member $member, RegisteredMethod $registeredMethod): array
    {
        $method = $registeredMethod->getMethod();
        return [
            'ID' => (int) $registeredMethod->ID,
            'urlSegment' => $method->getURLSegment(),
            'name' => $method->getName(),
            'isDefault' => (string) $member->DefaultRegisteredMethodID === (string) $registeredMethod->ID,
            'isBackupMethod' => MethodRegistry::singleton()->isBackupMethod($method),
            'Created' => $registeredMethod->Created,
        ];
    }
}
