<?php

namespace Yourboomax\SecurityScanner\Rules;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeFinder;
use Yourboomax\SecurityScanner\Confidence;
use Yourboomax\SecurityScanner\Owasp;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Severity;

final class MassAssignmentRule extends AbstractPhpRule
{
    /** Eloquent and query builder methods that write an array of attributes. */
    private const WRITE_METHODS = [
        'create', 'createquietly', 'forcecreate', 'forcecreatequietly', 'firstorcreate', 'firstornew', 'updateorcreate',
        'fill', 'forcefill', 'update', 'updatequietly', 'insert', 'insertgetid', 'insertorignore', 'upsert',
        'updateorinsert', 'createmany', 'createmanyquietly',
    ];

    private const FORCE_METHODS = ['forcefill', 'forcecreate', 'forcecreatequietly'];

    /** Attribute names that should never be writable from a form. */
    private const SENSITIVE_ATTRIBUTES = '/^(is_?admin|admin|super_?admin|is_?super(_?admin)?|role|roles|role_id|permissions?|group_id|groups|balance|credits?|wallet|is_?verified|email_verified_at|verified|approved|is_?approved|user_id|owner_id|author_id|team_id|tenant_id|company_id|organi[sz]ation_id|account_id|workspace_id|api_token|api_key|remember_token|two_factor_secret|plan|plan_id|subscription_id)$/i';

    /** @var array<string, array{guardedEmpty: bool, fillable: list<string>|null}|null> */
    private array $models = [];

    /** @var array<int, array<string, string>> function id => variable => class */
    private array $variableClasses = [];

    protected function describe(): RuleMeta
    {
        return new RuleMeta(
            id: 'mass-assignment',
            title: 'Mass assignment',
            summary: 'Every request field is written to a model or table at once ($request->all() into create(), update() or fill()), or model protection is switched off with $guarded = [] or Model::unguard(), so a user can set columns the form never showed, such as is_admin.',
            severity: Severity::High,
            confidence: Confidence::Medium,
            cwe: 915,
            cweTitle: 'Improperly Controlled Modification of Dynamically-Determined Object Attributes',
            owasp: Owasp::A08,
            fix: 'Write $request->validated() or $request->only([...]) instead of $request->all(), and list writable columns in $fillable rather than emptying $guarded.',
        );
    }

    public function visit(Node $node, PhpContext $context): void
    {
        if ($node instanceof Stmt\Property) {
            $this->checkGuarded($node, $context);

            return;
        }

        if ($node instanceof Expr\StaticCall && Code::methodName($node) === 'unguard' && ! $context->isDatabaseScript()) {
            $context->report(
                $this,
                $node,
                sprintf('%s::unguard() switches off mass assignment protection for every model from here on.', Code::shortClassName($node->class) ?? 'Model'),
                severity: Severity::Medium,
                confidence: Confidence::High,
                fix: 'Remove the call. Seeders may use Model::unguarded(fn () => ...) so protection comes back afterwards.',
            );

            return;
        }

        if ($node instanceof Expr\New_ && $node->class instanceof Node\Name) {
            // Plenty of classes take an array in the constructor (DTOs,
            // collections), so only known models count here.
            $class = (string) Code::className($node->class);
            $model = $context->project !== null ? $this->model($context->project, $class) : null;

            if (str_contains($class, '\\Models\\') || ($model !== null && ($model['guardedEmpty'] || $model['fillable'] !== null))) {
                $this->checkWrite($node, 'new '.Code::shortClassName($node->class).'()', $class, $context);
            }

            return;
        }

        if ($node instanceof Node\FunctionLike || $node instanceof Expr\Assign) {
            $this->rememberClasses($node, $context);

            return;
        }

        if ($node instanceof Expr\StaticCall || $node instanceof Expr\MethodCall || $node instanceof Expr\NullsafeMethodCall) {
            $method = Code::methodName($node);

            if ($method === null || ! in_array($method, self::WRITE_METHODS, true)) {
                return;
            }

            if ($node instanceof Expr\StaticCall) {
                $class = Code::className($node->class);
                $label = Code::shortClassName($node->class).'::'.Code::methodLabel($node).'()';
            } else {
                // $this->create() is the class's own method and (new
                // RegisterController)->create() is not a model either.
                if (Code::variableName($node->var) === 'this' || $node->var instanceof Expr\New_) {
                    return;
                }

                $class = $this->receiverClass($node->var, $context);
                $label = '->'.Code::methodLabel($node).'()';
            }

            $this->checkWrite($node, $label, $class, $context, in_array($method, self::FORCE_METHODS, true));
        }
    }

    /**
     * Attributes assigned on the same variable in the same function, as in
     * $item->fill($request->all()); $item->company_id = $allowedCompany;
     * where the code puts its own value over whatever the request sent.
     *
     * @return list<string>
     */
    private function overriddenAttributes(?Expr $receiver, PhpContext $context): array
    {
        $name = $receiver !== null ? Code::variableName($receiver) : null;
        $function = $context->function();

        if ($name === null || $function === null) {
            return [];
        }

        $finder = new NodeFinder;
        $attributes = [];

        foreach ($finder->findInstanceOf($function, Expr\Assign::class) as $assign) {
            if ($assign->var instanceof Expr\PropertyFetch && Code::variableName($assign->var->var) === $name) {
                $attributes[] = (string) Code::propertyName($assign->var);
            }
        }

        return $attributes;
    }

    /**
     * Remembers which model class a variable holds, from a typed parameter
     * (route model binding), new Model, or Model::find() and friends, so
     * $post->update($request->all()) can be checked against Post's $fillable.
     */
    private function rememberClasses(Node\FunctionLike|Expr\Assign $node, PhpContext $context): void
    {
        $function = $context->function();
        $key = $function === null ? 0 : spl_object_id($function);

        if ($node instanceof Node\FunctionLike) {
            foreach ($node->getParams() as $param) {
                $name = Code::variableName($param->var);
                $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

                if ($name !== null && $type instanceof Node\Name) {
                    $this->variableClasses[$key][$name] = (string) Code::className($type);
                }
            }

            return;
        }

        $name = Code::variableName($node->var);

        if ($name === null) {
            return;
        }

        $root = $node->expr instanceof Expr\New_ ? $node->expr : Code::chainRoot($node->expr);
        $classNode = $root instanceof Expr\New_ || $root instanceof Expr\StaticCall ? $root->class : null;
        $class = $classNode instanceof Node\Name ? Code::className($classNode) : null;

        if ($class !== null && $classNode !== null && ! in_array(Code::shortClassName($classNode), ['DB', 'Request', 'Http', 'Validator', 'Str', 'Arr'], true)) {
            $this->variableClasses[$key][$name] = $class;
        } else {
            unset($this->variableClasses[$key][$name]);
        }
    }

    private function receiverClass(Expr $receiver, PhpContext $context): ?string
    {
        $name = Code::variableName($receiver);
        $function = $context->function();

        return $name !== null && $function !== null ? ($this->variableClasses[spl_object_id($function)][$name] ?? null) : null;
    }

    private function checkWrite(Expr\CallLike $call, string $label, ?string $class, PhpContext $context, bool $forced = false): void
    {
        foreach (Code::args($call) as $arg) {
            $taint = $context->taintOf($arg->value);

            if ($taint === null || ! $taint->wholeRequest) {
                continue;
            }

            if ($forced) {
                $context->report(
                    $this,
                    $call,
                    sprintf('%s passes %s to %s, which ignores $fillable and $guarded. Every column can be set by the user.', $context->slice($arg->value, 50), 'every request field', $label),
                    severity: Severity::Critical,
                    confidence: Confidence::High,
                );

                return;
            }

            $model = $class !== null && $context->project !== null ? $this->model($context->project, $class) : null;
            $receiver = $call instanceof Expr\MethodCall || $call instanceof Expr\NullsafeMethodCall ? $call->var : null;
            $assessment = $this->assess($model, $this->overriddenAttributes($receiver, $context));

            // $this->repository->update($request->all()): a service or
            // repository in between often picks the fields itself.
            // Without the model file, an instance call could be anything
            // with a fill() or update() method, so it is only a lead.
            if ($assessment !== null && $model === null && $receiver !== null) {
                $assessment[1] = Confidence::Low;
            }

            if ($assessment === null) {
                return;
            }

            [$severity, $confidence, $detail] = $assessment;

            $context->report(
                $this,
                $call,
                sprintf('%s writes every request field through %s. %s', $context->slice($arg->value, 50), $label, $detail),
                severity: $severity,
                confidence: $confidence,
            );

            return;
        }
    }

    /**
     * @param  array{guardedEmpty: bool, fillable: list<string>|null}|null  $model
     * @param  list<string>  $overridden  Attributes the code sets itself after the mass write.
     * @return array{Severity, Confidence, string}|null null when $fillable already keeps sensitive columns out
     */
    private function assess(?array $model, array $overridden = []): ?array
    {
        if ($model === null) {
            return [Severity::High, Confidence::Medium, 'Only $fillable on the model stands between the user and columns such as is_admin.'];
        }

        if ($model['guardedEmpty']) {
            return [Severity::High, Confidence::High, 'The model has $guarded = [], so the user can set any column, is_admin included.'];
        }

        $sensitive = array_values(array_filter(
            $model['fillable'] ?? [],
            fn (string $name): bool => preg_match(self::SENSITIVE_ATTRIBUTES, $name) && ! in_array($name, $overridden, true),
        ));

        if ($sensitive !== []) {
            return [Severity::High, Confidence::High, sprintf('$fillable on the model includes %s, so the user can set those too.', implode(', ', $sensitive))];
        }

        // A short $fillable is the protection Laravel intends, so this is not
        // reported. A model with neither list is fully guarded by default.
        return null;
    }

    private function checkGuarded(Stmt\Property $property, PhpContext $context): void
    {
        $class = $context->class();

        if ($class === null || $property->isStatic()) {
            return;
        }

        foreach ($property->props as $item) {
            if ($item->name->toString() !== 'guarded' || ! $item->default instanceof Expr\Array_ || $item->default->items !== []) {
                continue;
            }

            if (! $class->isModel() && ! str_contains((string) $class->parent, 'Model')) {
                continue;
            }

            $context->report(
                $this,
                $property,
                sprintf('%s sets $guarded = [], so any create(), update() or fill() with unfiltered input can write every column.', $class->shortName() ?? 'This model'),
                severity: Severity::Low,
                confidence: Confidence::Low,
                fix: 'List writable columns in $fillable instead, or make sure every write uses $request->validated().',
            );
        }
    }

    /**
     * What the model declares about mass assignment, read from its class file.
     *
     * @return array{guardedEmpty: bool, fillable: list<string>|null}|null
     */
    private function model(Project $project, string $class): ?array
    {
        $key = $project->root.'|'.$class;

        if (array_key_exists($key, $this->models)) {
            return $this->models[$key];
        }

        $ast = $project->classFile($class)?->ast();

        if ($ast === null) {
            return $this->models[$key] = null;
        }

        $info = ['guardedEmpty' => false, 'fillable' => null];
        $finder = new NodeFinder;

        foreach ($finder->findInstanceOf($ast, Node\PropertyItem::class) as $item) {
            $name = $item->name->toString();

            if ($name === 'guarded' && $item->default instanceof Expr\Array_ && $item->default->items === []) {
                $info['guardedEmpty'] = true;
            }

            if ($name === 'fillable' && $item->default instanceof Expr\Array_) {
                $info['fillable'] = array_values(array_filter(array_map(
                    fn (?Node\ArrayItem $entry): ?string => $entry !== null ? Code::stringValue($entry->value) : null,
                    $item->default->items,
                )));
            }
        }

        return $this->models[$key] = $info;
    }
}
