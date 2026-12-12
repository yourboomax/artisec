<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Severity;

/**
 * Heuristic: finds routes that change data (POST, PUT, PATCH, DELETE and the
 * write actions of resource routes) where no authentication or authorization
 * is visible on the route, its groups, the file it is loaded from, or the
 * controller. Public by design routes (login, webhooks, contact forms) are
 * skipped by URI.
 */
final class RouteMissingAuthRule extends AbstractRule implements ProjectRule
{
    private const WRITE_VERBS = ['post', 'put', 'patch', 'delete'];

    private const RESOURCE_WRITE_ACTIONS = ['store', 'update', 'destroy'];

    /** Middleware names that mean some kind of access check. */
    private const PROTECTIVE = '/auth|admin|role|permission|can:|signed|verified|jwt|sanctum|passport|abilit|scope|owner|token|apikey|api[._-]key|password\.confirm|subscribed|staff|superuser|member/i';

    /** URIs that are public on purpose. */
    private const PUBLIC_URI = '/(^|[\/._-])(login|logout|register|registration|signup|sign-up|signin|sign-in|password|forgot|reset|verify|verification|webhooks?|hooks?|callback|notify|notifications?|ipn|contact|newsletter|subscribe|unsubscribe|search|csrf-cookie|broadcasting|two-factor|2fa|otp|tokens?|oauth|auth|feedback|track|tracking|telemetry|livewire|_ignition|health|ping|cart|checkout|guest|public|locale|lang|language|cookie|consent|captcha|stripe|paypal|midtrans|xendit|tripay|duitku|github|gitlab|slack|telegram|whatsapp|mailgun|sendgrid|twilio|invitations?|magic-link|sso|saml|webauthn|passkeys?|confirm)([\/._-]|$)/i';

    /** Controller names that are public on purpose. */
    private const PUBLIC_CONTROLLER = '/(Login|Logout|Register|Registration|Password|Auth|Webhook|Callback|Verif|Session|Signup|SignUp|Oauth|OAuth|Socialite|Saml|Sso|Contact|Newsletter|Subscribe|Unsubscribe|Invitation)/';

    /** Calls in a controller action or closure that show an access check. */
    private const ACCESS_CHECK_CALLS = ['authorize', 'authorizeforuser', 'authorizeresource', 'can', 'cannot', 'cant', 'allows', 'denies', 'check', 'inspect', 'user', 'id', 'guest', 'abort_if', 'abort_unless', 'hasrole', 'hasanyrole', 'haspermissionto', 'isadmin'];

    /** @var array<string, array{all: bool, only: list<string>|null, except: list<string>}|null> */
    private array $controllers = [];

    /** @var array<string, list<string>> */
    private array $groups = [];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'route-missing-auth',
            title: 'State changing route without authentication',
            summary: 'A POST, PUT, PATCH or DELETE route has no auth middleware on the route, its group or its controller, and no authorization call in its action, so anonymous users may be able to change data.',
            severity: Severity::Medium,
            confidence: Confidence::Low,
            cwe: 306,
            cweTitle: 'Missing Authentication for Critical Function',
            owasp: Owasp::A07,
            fix: 'Put the route in a Route::middleware("auth")->group(...), or authorize inside the action with $this->authorize() or Gate::authorize(). Public routes such as webhooks should verify a signature instead.',
        );
    }

    public function checkProject(Project $project, FindingCollector $findings): void
    {
        $routeFiles = array_values(array_filter($project->phpFiles(), fn (SourceFile $file): bool => $file->isUnder('routes')));

        if ($routeFiles === []) {
            return;
        }

        $this->groups = $this->middlewareGroups($project);
        $fileMiddleware = $this->fileMiddleware($project, $routeFiles);

        foreach ($routeFiles as $file) {
            $ast = $file->ast();
            $base = $fileMiddleware[$file->relativePath] ?? [];

            if ($ast === null || $this->isProtective($base) || in_array($file->basename(), ['channels.php', 'console.php'], true)) {
                continue;
            }

            $this->walk($ast, $base, null, $file, $project, $findings);
        }
    }

    /**
     * Middleware each route file is loaded with, from bootstrap/app.php
     * (withRouting and then callbacks), route service providers and route
     * files that load other route files. web.php and api.php fall back to
     * the web and api groups, as in a default Laravel app.
     *
     * @param  list<SourceFile>  $routeFiles
     * @return array<string, list<string>>
     */
    private function fileMiddleware(Project $project, array $routeFiles): array
    {
        $loaders = $routeFiles;
        foreach (['bootstrap/app.php', 'app/Providers/RouteServiceProvider.php', 'app/Providers/AppServiceProvider.php'] as $path) {
            $file = $project->file($path);
            if ($file !== null) {
                $loaders[] = $file;
            }
        }

        $middleware = ['routes/web.php' => ['web'], 'routes/api.php' => ['api']];
        $finder = new NodeFinder;

        foreach ($loaders as $loader) {
            foreach ($finder->findInstanceOf($loader->ast() ?? [], Expr\MethodCall::class) as $call) {
                $name = Code::methodName($call);

                if ($name === 'group') {
                    $target = $this->routeFilePath(Code::arg($call, 0), $loader);

                    if ($target !== null) {
                        $middleware[$target] = $this->chainMiddleware($call);
                    }
                }

                if ($name === 'withrouting') {
                    foreach (['web', 'api'] as $group) {
                        $target = $this->routeFilePath(Code::arg($call, 99, $group), $loader);

                        if ($target !== null) {
                            $middleware[$target] = [$group];
                        }
                    }
                }
            }
        }

        return $middleware;
    }

    /**
     * Middleware groups from app/Http/Kernel.php (Laravel 10 and older) and
     * from $middleware->group() and friends in bootstrap/app.php.
     *
     * @return array<string, list<string>>
     */
    private function middlewareGroups(Project $project): array
    {
        $groups = [];
        $finder = new NodeFinder;

        foreach ($finder->findInstanceOf($project->file('app/Http/Kernel.php')?->ast() ?? [], Node\PropertyItem::class) as $property) {
            if ($property->name->toString() === 'middlewareGroups' && $property->default instanceof Expr\Array_) {
                foreach ($property->default->items as $item) {
                    $group = $item instanceof Node\ArrayItem ? Code::arrayKey($item) : null;
                    if ($group !== null && $item instanceof Node\ArrayItem) {
                        $groups[$group] = $this->middlewareValues($item->value);
                    }
                }
            }
        }

        foreach ($finder->findInstanceOf($project->file('bootstrap/app.php')?->ast() ?? [], Expr\MethodCall::class) as $call) {
            $name = Code::methodName($call);

            if (in_array($name, ['group', 'appendtogroup', 'prependtogroup'], true) && Code::variableName($call->var) === 'middleware') {
                $group = Code::stringValue(Code::arg($call, 0));
                if ($group !== null) {
                    $groups[$group] = [...($name === 'group' ? [] : $groups[$group] ?? []), ...$this->middlewareValues(Code::arg($call, 1))];
                }
            }

            if (in_array($name, ['web', 'api'], true) && Code::variableName($call->var) === 'middleware') {
                $groups[$name] = [
                    ...$groups[$name] ?? [],
                    ...$this->middlewareValues(Code::arg($call, 0, 'append')),
                    ...$this->middlewareValues(Code::arg($call, 1, 'prepend')),
                ];
            }
        }

        return $groups;
    }

    /**
     * @param  array<Node>  $statements
     * @param  list<string>  $middleware
     */
    private function walk(array $statements, array $middleware, ?string $controller, SourceFile $file, Project $project, FindingCollector $findings): void
    {
        foreach ($statements as $statement) {
            if ($statement instanceof Stmt\Expression) {
                $this->expression($statement->expr, $middleware, $controller, $file, $project, $findings);

                continue;
            }

            // Routes inside if blocks, loops and the like still count.
            foreach (['stmts', 'else', 'elseifs'] as $property) {
                $children = $statement->{$property} ?? null;

                if ($children instanceof Stmt\Else_) {
                    $children = $children->stmts;
                }

                if (is_array($children)) {
                    $this->walk($children, $middleware, $controller, $file, $project, $findings);
                }
            }
        }
    }

    /**
     * @param  list<string>  $middleware
     */
    private function expression(Expr $expr, array $middleware, ?string $controller, SourceFile $file, Project $project, FindingCollector $findings): void
    {
        $calls = array_reverse(Code::chainCalls($expr));
        $root = $calls[0][1] ?? null;

        if (! $root instanceof Expr\StaticCall || Code::shortClassName($root->class) !== 'Route') {
            return;
        }

        $middleware = [...$middleware, ...$this->chainMiddleware($expr)];
        $removed = $this->middlewareFrom('withoutmiddleware', $calls);
        $middleware = array_values(array_diff($middleware, $removed));

        foreach ($calls as [$name, $call]) {
            if ($name === 'controller') {
                $controller = Code::className($this->classConstant(Code::arg($call, 0)) ?? new Node\Name('')) ?: $controller;
            }
        }

        foreach ($calls as [$name, $call]) {
            if ($name !== 'group') {
                continue;
            }

            foreach (Code::args($call) as $arg) {
                if ($arg->value instanceof Expr\Closure || $arg->value instanceof Expr\ArrowFunction) {
                    $body = $arg->value instanceof Expr\Closure ? $arg->value->stmts : [new Stmt\Expression($arg->value->expr)];
                    $this->walk($body, $middleware, $controller, $file, $project, $findings);
                }
            }

            return;
        }

        $this->checkRoute($calls, $middleware, $controller, $file, $project, $findings);
    }

    /**
     * @param  list<array{string, Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall}>  $calls  root first
     * @param  list<string>  $middleware
     */
    private function checkRoute(array $calls, array $middleware, ?string $controller, SourceFile $file, Project $project, FindingCollector $findings): void
    {
        [$verb, $definition] = $calls[0];

        if (! $definition instanceof Expr\StaticCall) {
            return;
        }

        $uri = (string) Code::stringValue(Code::arg($definition, 0));

        $actions = $this->writeActions($verb, $calls, $definition);

        if ($actions === [] || $this->isProtective($middleware) || $this->isExplicitlyPublic($middleware) || preg_match(self::PUBLIC_URI, $uri)) {
            return;
        }

        [$class, $methods, $closure] = $this->action($verb, $definition, $controller, $file);

        // LoginController, WebhookController and friends are public by design.
        if ($class !== null && preg_match(self::PUBLIC_CONTROLLER, $this->shortName($class))) {
            return;
        }

        if ($closure !== null && $this->hasAccessCheck($closure)) {
            return;
        }

        if ($class !== null) {
            $methods = array_values(array_filter($methods, fn (string $method): bool => ! $this->controllerProtects($project, $class, $method)));

            if ($methods === []) {
                return;
            }
        }

        $where = $class !== null ? sprintf(', its groups or %s', $this->shortName($class)) : ' or its groups';

        $findings->report(
            $this,
            $file->relativePath,
            $definition->getStartLine(),
            sprintf('%s %s changes data, but no auth middleware was found on the route%s.', strtoupper($verb === 'resource' || $verb === 'apiresource' ? 'resource' : $verb), $uri !== '' ? $uri : '(route)', $where),
        );
    }

    /**
     * Write actions a route definition registers. Empty for read only routes.
     *
     * @param  list<array{string, Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall}>  $calls
     * @return list<string>
     */
    private function writeActions(string $verb, array $calls, Expr\StaticCall $definition): array
    {
        if (in_array($verb, self::WRITE_VERBS, true) || $verb === 'any') {
            return [$verb];
        }

        if ($verb === 'match') {
            $verbs = Code::arg($definition, 0);
            $list = $verbs instanceof Expr\Array_ ? array_map(fn (?Node\ArrayItem $item): string => strtolower((string) Code::stringValue($item?->value)), $verbs->items) : [];

            return array_values(array_intersect($list, self::WRITE_VERBS));
        }

        if ($verb !== 'resource' && $verb !== 'apiresource') {
            return [];
        }

        $actions = self::RESOURCE_WRITE_ACTIONS;

        foreach ($calls as [$name, $call]) {
            $listed = $this->stringList(Code::arg($call, 0));

            if ($name === 'only') {
                $actions = array_values(array_intersect($actions, $listed));
            } elseif ($name === 'except') {
                $actions = array_values(array_diff($actions, $listed));
            }
        }

        return $actions;
    }

    /**
     * @return array{?string, list<string>, ?Expr} controller class, methods, closure
     */
    private function action(string $verb, Expr\StaticCall $definition, ?string $controller, SourceFile $file): array
    {
        $action = Code::arg($definition, $verb === 'match' ? 2 : 1);

        if ($verb === 'resource' || $verb === 'apiresource') {
            $class = $this->classConstant($action);

            return [$class !== null ? Code::className($class) : null, self::RESOURCE_WRITE_ACTIONS, null];
        }

        if ($action instanceof Expr\Closure || $action instanceof Expr\ArrowFunction) {
            return [null, [], $action];
        }

        if ($action instanceof Expr\Array_ && count($action->items) === 2) {
            [$first, $second] = $action->items;
            $class = $this->classConstant($first instanceof Node\ArrayItem ? $first->value : null);
            $method = Code::stringValue($second instanceof Node\ArrayItem ? $second->value : null);

            return [$class !== null ? Code::className($class) : null, $method !== null ? [$method] : [], null];
        }

        $class = $this->classConstant($action);
        if ($class !== null) {
            return [Code::className($class), ['__invoke'], null];
        }

        $string = Code::stringValue($action);

        if ($string !== null && str_contains($string, '@')) {
            [$class, $method] = explode('@', $string, 2);

            return [str_contains($class, '\\') ? $class : 'App\\Http\\Controllers\\'.$class, [$method], null];
        }

        if ($string !== null && $controller !== null) {
            return [$controller, [$string], null];
        }

        return [null, [], null];
    }

    private function controllerProtects(Project $project, string $class, string $method, int $depth = 0): bool
    {
        $key = $project->root.'|'.$class;

        if (! array_key_exists($key, $this->controllers)) {
            $this->controllers[$key] = $this->readController($project, $class, $depth);
        }

        $info = $this->controllers[$key];

        if ($info === null) {
            // Unknown controller: cannot tell, so do not guess.
            return true;
        }

        if ($info['all'] && ! in_array($method, $info['except'], true)) {
            return true;
        }

        if ($info['only'] !== null && in_array($method, $info['only'], true)) {
            return true;
        }

        return $this->methodChecksAccess($project, $class, $method);
    }

    /**
     * @return array{all: bool, only: list<string>|null, except: list<string>}|null
     */
    private function readController(Project $project, string $class, int $depth): ?array
    {
        $node = $this->classNode($project, $class);

        if ($node === null) {
            return null;
        }

        $info = ['all' => false, 'only' => null, 'except' => []];
        $finder = new NodeFinder;

        // #[Middleware('auth')], #[Authorize], #[Can('...')]
        foreach ($node->attrGroups as $group) {
            foreach ($group->attrs as $attribute) {
                $name = (string) Code::shortClassName($attribute->name);
                $argument = isset($attribute->args[0]) ? Code::stringValue($attribute->args[0]->value) : null;

                if (in_array($name, ['Authorize', 'Can', 'Authenticated'], true) || ($name === 'Middleware' && $argument !== null && $this->isProtective([$argument]))) {
                    $info['all'] = true;
                }
            }
        }

        foreach ($node->getMethods() as $method) {
            $lower = $method->name->toLowerString();

            // Laravel 10 and older: $this->middleware('auth')->except([...]) in the constructor.
            if ($lower === '__construct') {
                foreach ($finder->findInstanceOf($method->stmts ?? [], Expr\MethodCall::class) as $call) {
                    $name = Code::methodName($call);

                    if ($name === 'authorizeresource') {
                        $info['all'] = true;
                    }

                    if ($name !== 'middleware' || ! $this->isProtective($this->middlewareValues(Code::arg($call, 0)))) {
                        continue;
                    }

                    $this->applyScope($call, $info);
                }
            }

            // Laravel 11+: public static function middleware(): array
            if ($lower === 'middleware' && $method->isStatic()) {
                foreach ($finder->findInstanceOf($method->stmts ?? [], Node\ArrayItem::class) as $item) {
                    $value = $item->value;

                    if ($value instanceof Expr\New_ && Code::shortClassName($value->class) === 'Middleware') {
                        if (! $this->isProtective($this->middlewareValues(Code::arg($value, 0, 'middleware')))) {
                            continue;
                        }

                        $only = Code::arg($value, 1, 'only');
                        $except = Code::arg($value, 2, 'except');

                        if ($only !== null) {
                            $info['only'] = [...($info['only'] ?? []), ...$this->stringList($only)];
                        } else {
                            $info['all'] = true;
                            $info['except'] = [...$info['except'], ...$this->stringList($except)];
                        }
                    } elseif ($item->getAttribute('parent')?->getAttribute('parent') instanceof Stmt\Return_ && $this->isProtective($this->middlewareValues($value))) {
                        $info['all'] = true;
                    }
                }
            }
        }

        // A base controller such as AdminController often holds the middleware.
        if (! $info['all'] && $depth < 3 && $node->extends !== null) {
            $parent = Code::className($node->extends);

            if ($parent !== null && $parent !== $class && ! str_starts_with($parent, 'Illuminate\\')) {
                $parentInfo = $this->readController($project, $parent, $depth + 1);

                if ($parentInfo !== null && $parentInfo['all']) {
                    $info['all'] = true;
                    $info['except'] = [...$info['except'], ...$parentInfo['except']];
                }
            }
        }

        return $info;
    }

    /**
     * @param  array{all: bool, only: list<string>|null, except: list<string>}  $info
     */
    private function applyScope(Expr\MethodCall $middlewareCall, array &$info): void
    {
        $parent = $middlewareCall->getAttribute('parent');

        if ($parent instanceof Expr\MethodCall && $parent->var === $middlewareCall) {
            $listed = $this->stringList(Code::arg($parent, 0));

            if (Code::methodName($parent) === 'only') {
                $info['only'] = [...($info['only'] ?? []), ...$listed];

                return;
            }

            if (Code::methodName($parent) === 'except') {
                $info['all'] = true;
                $info['except'] = [...$info['except'], ...$listed];

                return;
            }
        }

        $info['all'] = true;
    }

    private function methodChecksAccess(Project $project, string $class, string $method): bool
    {
        $node = $this->classNode($project, $class);
        $function = $node?->getMethod($method);

        if ($function === null) {
            // Inherited or magic: nothing to read, do not guess.
            return true;
        }

        foreach ($function->attrGroups as $group) {
            foreach ($group->attrs as $attribute) {
                if (in_array(Code::shortClassName($attribute->name), ['Authorize', 'Can', 'Middleware', 'Authenticated'], true)) {
                    return true;
                }
            }
        }

        // A FormRequest's authorize() can reject the request too.
        foreach ($function->params as $param) {
            $type = $param->type instanceof Node\Name ? Code::className($param->type) : null;

            if ($type !== null && str_ends_with($type, 'Request') && $type !== 'Illuminate\\Http\\Request' && $this->formRequestAuthorizes($project, $type)) {
                return true;
            }
        }

        return $this->hasAccessCheck($function);
    }

    private function formRequestAuthorizes(Project $project, string $class): bool
    {
        $authorize = $this->classNode($project, $class)?->getMethod('authorize');

        if ($authorize === null) {
            return false;
        }

        $finder = new NodeFinder;
        $return = $finder->findFirstInstanceOf($authorize->stmts ?? [], Stmt\Return_::class);

        return $return instanceof Stmt\Return_ && ! Code::isTrue($return->expr);
    }

    private function hasAccessCheck(Node $function): bool
    {
        $finder = new NodeFinder;

        return $finder->findFirst($function, function (Node $node): bool {
            if ($node instanceof Expr\FuncCall) {
                return in_array(Code::funcName($node), ['abort_if', 'abort_unless', 'auth', 'policy'], true);
            }

            if ($node instanceof Expr\MethodCall || $node instanceof Expr\StaticCall || $node instanceof Expr\NullsafeMethodCall) {
                $name = Code::methodName($node);

                if ($node instanceof Expr\StaticCall && in_array(Code::shortClassName($node->class), ['Gate', 'Auth'], true)) {
                    return true;
                }

                return in_array($name, self::ACCESS_CHECK_CALLS, true);
            }

            return false;
        }) !== null;
    }

    private function classNode(Project $project, string $class): ?Stmt\Class_
    {
        $ast = $project->classFile($class)?->ast();

        if ($ast === null) {
            return null;
        }

        $finder = new NodeFinder;
        $found = $finder->findFirst($ast, fn (Node $node): bool => $node instanceof Stmt\Class_ && $node->namespacedName?->toString() === ltrim($class, '\\'));

        return $found instanceof Stmt\Class_ ? $found : null;
    }

    /**
     * Middleware applied by a call chain: ->middleware(...) calls and the
     * "middleware" key of an array passed to group().
     *
     * @return list<string>
     */
    private function chainMiddleware(Expr $expr): array
    {
        $calls = Code::chainCalls($expr);
        $middleware = $this->middlewareFrom('middleware', $calls);

        foreach ($calls as [$name, $call]) {
            if ($name === 'group') {
                $options = Code::arg($call, 0);

                if ($options instanceof Expr\Array_) {
                    array_push($middleware, ...$this->middlewareValues(Code::arrayValue($options, 'middleware')));
                }
            }
        }

        return $middleware;
    }

    /**
     * @param  list<array{string, Expr\MethodCall|Expr\NullsafeMethodCall|Expr\StaticCall}>  $calls
     * @return list<string>
     */
    private function middlewareFrom(string $method, array $calls): array
    {
        $values = [];

        foreach ($calls as [$name, $call]) {
            if ($name === $method) {
                foreach (Code::args($call) as $arg) {
                    array_push($values, ...$this->middlewareValues($arg->value));
                }
            }
        }

        return $values;
    }

    /**
     * @return list<string>
     */
    private function middlewareValues(?Expr $value): array
    {
        if ($value instanceof Expr\Array_) {
            $values = [];
            foreach ($value->items as $item) {
                if ($item !== null) {
                    array_push($values, ...$this->middlewareValues($item->value));
                }
            }

            return $values;
        }

        $string = Code::stringValue($value);
        if ($string !== null) {
            return [$string];
        }

        $class = $this->classConstant($value);
        if ($class !== null) {
            return [(string) Code::className($class)];
        }

        // Middleware::using(...), new Authenticate(...), and similar.
        if ($value instanceof Expr\StaticCall || $value instanceof Expr\New_) {
            $class = $value instanceof Expr\StaticCall ? $value->class : $value->class;

            return $class instanceof Node\Name ? [(string) Code::className($class)] : [];
        }

        return [];
    }

    /**
     * @param  list<string>  $middleware
     */
    private function isProtective(array $middleware): bool
    {
        // A group name such as "api" stands for the middleware inside it.
        foreach ($middleware as $name) {
            if (isset($this->groups[$name])) {
                array_push($middleware, ...array_diff($this->groups[$name], [$name]));
            }
        }

        foreach ($middleware as $name) {
            if (stripos($name, 'csrf') === false && preg_match(self::PROTECTIVE, $name)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  list<string>  $middleware
     */
    private function isExplicitlyPublic(array $middleware): bool
    {
        foreach ($middleware as $name) {
            if (preg_match('/^(guest|throttle:.*login.*)$|RedirectIfAuthenticated/i', $name)) {
                return true;
            }
        }

        return false;
    }

    private function classConstant(?Expr $value): ?Node\Name
    {
        return $value instanceof Expr\ClassConstFetch && $value->class instanceof Node\Name
            && $value->name instanceof Node\Identifier && $value->name->toLowerString() === 'class'
            ? $value->class
            : null;
    }

    /**
     * @return list<string>
     */
    private function stringList(?Expr $value): array
    {
        if ($value instanceof Expr\Array_) {
            return array_values(array_filter(array_map(fn (?Node\ArrayItem $item): ?string => Code::stringValue($item?->value), $value->items)));
        }

        $string = Code::stringValue($value);

        return $string !== null ? [$string] : [];
    }

    /**
     * Turns base_path('routes/admin.php') or __DIR__.'/admin.php' into a project relative path.
     */
    private function routeFilePath(?Expr $value, SourceFile $loader): ?string
    {
        if ($value instanceof Expr\FuncCall && Code::funcName($value) === 'base_path') {
            $path = Code::stringValue(Code::arg($value, 0));

            return $path !== null ? ltrim($path, '/') : null;
        }

        if ($value instanceof Expr\BinaryOp\Concat && $value->left instanceof Node\Scalar\MagicConst\Dir) {
            $relative = Code::stringValue($value->right);

            if ($relative === null) {
                return null;
            }

            $parts = [];
            foreach (explode('/', dirname($loader->relativePath).'/'.ltrim($relative, '/')) as $segment) {
                if ($segment === '..') {
                    array_pop($parts);
                } elseif ($segment !== '.' && $segment !== '') {
                    $parts[] = $segment;
                }
            }

            return implode('/', $parts);
        }

        return null;
    }

    private function shortName(string $class): string
    {
        $position = strrpos($class, '\\');

        return $position === false ? $class : substr($class, $position + 1);
    }
}
