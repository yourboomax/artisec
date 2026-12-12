<?php

namespace Yourboomax\SecurityScanner\Php\Taint;

use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Identifier;
use PhpParser\Node\Name;
use PhpParser\Node\Scalar;
use PhpParser\Node\Stmt;
use Yourboomax\SecurityScanner\Php\Code;
use Yourboomax\SecurityScanner\Php\PhpContext;
use Yourboomax\SecurityScanner\Rules\Support\UrlTarget;

/**
 * Follows user input through simple assignments inside one function body.
 *
 * Sources: Request objects (typed parameters, request(), the Request facade,
 * $this inside a FormRequest), superglobals, old(), public Livewire
 * properties, and URL parameters of controller actions and route closures.
 *
 * It does not follow data across functions, into properties, or through
 * functions it does not know. Unknown means "not tainted", which keeps false
 * positives down at the price of missing some flows.
 */
final class TaintTracker
{
    /** Request methods that return user data. */
    private const INPUT_METHODS = [
        'input', 'get', 'query', 'post', 'all', 'only', 'except', 'json', 'string', 'str', 'header', 'cookie',
        'route', 'getcontent', 'content', 'collect', 'keys', 'validated', 'validate', 'validatewithbag', 'safe',
        'fluent', 'array', 'toarray', 'getpayload', 'old', 'bearertoken', 'server',
    ];

    /** Request methods that return the full input when called without arguments. */
    private const WHOLE_WITHOUT_ARGS = ['input', 'post', 'query', 'json', 'collect', 'getpayload', 'array', 'fluent'];

    /** Request methods that always return the full input, or all of it minus a deny list. */
    private const WHOLE_ALWAYS = ['all', 'except', 'toarray'];

    /** Request methods that return an array of fields rather than one value. */
    private const ARRAY_METHODS = ['all', 'only', 'except', 'validated', 'validate', 'validatewithbag', 'safe', 'collect', 'keys', 'toarray', 'array', 'fluent'];

    /** Superglobals that are user input. */
    private const SUPERGLOBALS = ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'];

    /** Functions whose result carries the taint of their arguments. */
    private const PROPAGATORS = [
        'trim', 'ltrim', 'rtrim', 'strtolower', 'strtoupper', 'mb_strtolower', 'mb_strtoupper', 'ucfirst', 'lcfirst',
        'ucwords', 'sprintf', 'vsprintf', 'implode', 'join', 'str_replace', 'str_ireplace', 'preg_replace',
        'substr', 'mb_substr', 'urldecode', 'rawurldecode', 'base64_decode', 'json_decode', 'stripslashes',
        'html_entity_decode', 'htmlspecialchars_decode', 'strrev', 'str_pad', 'nl2br', 'strval', 'array_values',
        'array_merge', 'array_replace', 'array_filter', 'array_map', 'array_unique', 'array_reverse', 'array_slice',
        'explode', 'data_get', 'array_get', 'collect', 'str_repeat', 'trans', '__', 'array_pop', 'array_shift',
        'current', 'reset', 'end', 'array_first', 'array_last', 'head', 'last', 'value', 'gzuncompress',
        'gzinflate', 'hex2bin', 'iconv', 'mb_convert_encoding', 'utf8_decode', 'utf8_encode', 'str_word_count',
        'wordwrap', 'chunk_split', 'quotemeta', 'array_combine', 'array_flip', 'array_column', 'storage_path',
        'public_path', 'base_path', 'resource_path', 'app_path', 'database_path', 'lang_path', 'config_path',
        'realpath', 'dirname', 'pathinfo', 'urldecode', 'strtr', 'mb_str_pad', 'ucwords',
    ];

    /** Array functions that keep "this is the whole request" intact. */
    private const WHOLE_PROPAGATORS = ['array_merge', 'array_replace', 'array_filter', 'collect', 'array_map', 'array_reverse'];

    /** Functions whose result is safe for every sink. */
    private const NEUTRALIZERS = [
        'intval', 'floatval', 'boolval', 'abs', 'count', 'sizeof', 'strlen', 'mb_strlen', 'md5', 'sha1', 'hash',
        'hash_hmac', 'crc32', 'password_hash', 'bcrypt', 'is_numeric', 'is_int', 'is_string', 'is_array', 'round',
        'floor', 'ceil', 'max', 'min', 'number_format', 'in_array', 'array_key_exists', 'urlencode',
        'rawurlencode', 'http_build_query', 'base64_encode', 'bin2hex', 'ctype_digit', 'ctype_alnum', 'ctype_alpha',
        'filled', 'blank', 'empty', 'isset', 'str_contains', 'str_starts_with', 'str_ends_with', 'strpos',
        'stripos', 'preg_match', 'preg_match_all', 'array_search', 'similar_text', 'levenshtein', 'gettype',
        'get_debug_type', 'checkdate', 'strtotime', 'date', 'now', 'today', 'uniqid', 'time', 'microtime',
        'random_int', 'mt_rand', 'rand', 'str_slug', 'array_sum', 'array_product', 'json_validate', 'route',
    ];

    /** Functions that always return a number or a boolean. */
    private const NUMERIC_FUNCTIONS = [
        'intval', 'floatval', 'boolval', 'abs', 'count', 'sizeof', 'strlen', 'mb_strlen', 'round', 'floor', 'ceil',
        'max', 'min', 'number_format', 'array_sum', 'time', 'crc32', 'random_int',
    ];

    /** Validation rules after which a field can no longer carry an injection payload. */
    private const SAFE_VALIDATION_RULES = [
        'integer', 'int', 'numeric', 'boolean', 'bool', 'digits', 'digits_between', 'decimal', 'uuid', 'ulid', 'date',
        'date_format', 'date_equals', 'in', 'enum', 'ip', 'ipv4', 'ipv6', 'mac_address', 'timezone', 'accepted',
        'declined', 'alpha', 'alpha_num', 'alpha_dash', 'regex', 'hex_color', 'multiple_of', 'before', 'after',
    ];

    /** Request methods that read one field, named by their first argument. */
    private const FIELD_METHODS = ['input', 'get', 'query', 'post', 'string', 'str', 'json', 'validated', 'old'];

    /** Functions whose result the deployment decides, given constant arguments. */
    private const DEPLOYMENT_FUNCTIONS = [
        'config', 'env', 'storage_path', 'base_path', 'public_path', 'resource_path', 'app_path', 'database_path',
        'sys_get_temp_dir', 'url', 'route', 'asset',
    ];

    /** Functions that make a value safe for one kind of sink only. */
    private const SANITIZERS = [
        'e' => [Sink::Html],
        'htmlspecialchars' => [Sink::Html],
        'htmlentities' => [Sink::Html],
        'strip_tags' => [Sink::Html],
        'escapeshellarg' => [Sink::Command],
        'escapeshellcmd' => [Sink::Command],
        'basename' => [Sink::Path, Sink::Url],
        'addslashes' => [Sink::Sql],
        'mysqli_real_escape_string' => [Sink::Sql],
        'pg_escape_string' => [Sink::Sql],
        'pg_escape_literal' => [Sink::Sql],
    ];

    /** Methods that turn any value into something harmless (counts, booleans, numbers). */
    private const NEUTRALIZING_METHODS = [
        'count', 'isempty', 'isnotempty', 'has', 'hasany', 'contains', 'exists', 'tointeger', 'tofloat',
        'toboolean', 'length', 'integer', 'boolean', 'float', 'isvalid', 'getsize', 'hashname', 'store',
        'storeas', 'storepublicly', 'storepubliclyas', 'move', 'extension', 'getmimetype', 'guessextension',
        'path', 'getrealpath', 'getpathname', 'getfilename', 'isfile', 'is', 'isjson', 'isurl', 'isuuid',
        'isulid', 'isascii', 'startswith', 'endswith', 'test', 'slug', 'uuid', 'wordcount', 'sum', 'avg',
        'max', 'min', 'isnotfilled', 'filled', 'missing', 'when', 'unless', 'dimensions', 'getclientsize',
        'geterror', 'geterrormessage',
    ];

    /** UploadedFile methods that return what the client claimed about the file. */
    private const CLIENT_FILE_METHODS = ['getclientoriginalname', 'getclientoriginalextension', 'getclientmimetype', 'getclientoriginalpath'];

    /** Str:: helpers whose output cannot carry injection payloads. */
    private const SAFE_STR_METHODS = [
        'slug', 'uuid', 'ordereduuid', 'ulid', 'random', 'password', 'length', 'wordcount', 'isuuid', 'isulid',
        'isjson', 'isurl', 'isascii', 'is', 'contains', 'containsall', 'startswith', 'endswith', 'uuid7',
        'snake', 'kebab', 'camel', 'studly', 'ascii',
    ];

    /** @var list<Scope> */
    private array $scopes;

    private int $depth = 0;

    public function __construct(private readonly PhpContext $context)
    {
        $this->scopes = [new Scope];
    }

    public function scope(): Scope
    {
        return $this->scopes[count($this->scopes) - 1];
    }

    public function enterFunction(Node\FunctionLike $function): void
    {
        $parent = $this->scope();

        if ($function instanceof Expr\ArrowFunction) {
            $scope = $parent->copy();
        } else {
            $scope = new Scope;

            if ($function instanceof Expr\Closure) {
                foreach ($function->uses as $use) {
                    $name = Code::variableName($use->var);
                    if ($name === null) {
                        continue;
                    }
                    if (isset($parent->tainted[$name])) {
                        $scope->tainted[$name] = $parent->tainted[$name];
                    }
                    if (isset($parent->requestObjects[$name])) {
                        $scope->requestObjects[$name] = true;
                    }
                }
            }
        }

        foreach ($function->getParams() as $param) {
            $name = Code::variableName($param->var);

            if ($name === null) {
                continue;
            }

            $scope->assign($name, null);

            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

            if ($type instanceof Identifier && in_array($type->toLowerString(), ['int', 'float', 'bool'], true)) {
                $scope->constants[$name] = true;
            } elseif ($this->isRequestType($param->type) || ($param->type === null && $name === 'request')) {
                $scope->requestObjects[$name] = true;
            } elseif ($this->isRouteParameter($function, $param)) {
                $scope->tainted[$name] = new Taint('$'.$name, TaintKind::RouteParameter);
            }
        }

        $this->scopes[] = $scope;
    }

    public function leaveFunction(): void
    {
        if (count($this->scopes) > 1) {
            array_pop($this->scopes);
        }
    }

    public function handleAssignment(Expr\Assign|Expr\AssignRef|Expr\AssignOp $node): void
    {
        if ($node instanceof Expr\AssignOp) {
            if ($node instanceof Expr\AssignOp\Concat || $node instanceof Expr\AssignOp\Coalesce) {
                $taint = $this->of($node->expr);
                if ($taint !== null) {
                    $this->assignTarget($node->var, $taint->derived(), false, additive: true);
                }
            }

            return;
        }

        $taint = $this->of($node->expr);

        // "https://api.example.test/".$input keeps its host when stored in a
        // variable, so the variable is no longer a URL the user controls.
        if ($taint !== null && UrlTarget::hasFixedHost($node->expr, $this->isConstantValue(...))) {
            $taint = $taint->sanitizedFor(Sink::Url);
        }

        if ($node->var instanceof Expr\Variable && is_string($node->var->name)) {
            $this->scope()->assign($node->var->name, $taint, $this->isRequestObject($node->expr), $this->isConstantValue($node->expr));

            $method = $node->expr instanceof Expr\MethodCall || $node->expr instanceof Expr\StaticCall ? Code::methodName($node->expr) : null;
            if (in_array($method, ['validate', 'validated', 'validatewithbag'], true)) {
                $this->scope()->validatedArrays[$node->var->name] = true;
            } else {
                unset($this->scope()->validatedArrays[$node->var->name]);
            }

            return;
        }

        $this->assignTarget($node->var, $taint, $this->isRequestObject($node->expr));
    }

    /**
     * True for values the code fixes: literals, numbers, variables holding
     * those, and match or ternary expressions that only pick between them.
     * The usual allow list fix for a raw ORDER BY looks like this.
     */
    public function isConstantValue(Expr $expr): bool
    {
        return match (true) {
            Code::isConstant($expr) => true,
            $expr instanceof Expr\Variable => is_string($expr->name) && isset($this->scope()->constants[$expr->name]),
            $expr instanceof Expr\Cast\Int_, $expr instanceof Expr\Cast\Double, $expr instanceof Expr\Cast\Bool_ => true,
            $expr instanceof Expr\FuncCall => in_array(Code::funcName($expr), self::NUMERIC_FUNCTIONS, true)
                || (in_array(Code::funcName($expr), self::DEPLOYMENT_FUNCTIONS, true) && array_reduce(Code::args($expr), fn (bool $carry, Node\Arg $arg): bool => $carry && $this->isConstantValue($arg->value), true)),
            $expr instanceof Expr\MethodCall => in_array(Code::methodName($expr), ['integer', 'float', 'boolean', 'count', 'tointeger', 'tofloat', 'toboolean'], true),
            $expr instanceof Expr\Match_ => array_reduce($expr->arms, fn (bool $carry, Node\MatchArm $arm): bool => $carry && $this->isConstantValue($arm->body), true),
            $expr instanceof Expr\Ternary => ($expr->if === null || $this->isConstantValue($expr->if)) && $this->isConstantValue($expr->else),
            $expr instanceof Expr\BinaryOp\Concat => $this->isConstantValue($expr->left) && $this->isConstantValue($expr->right),
            $expr instanceof Expr\BinaryOp\Coalesce => $this->isConstantValue($expr->left) && $this->isConstantValue($expr->right),
            // Arithmetic and comparisons give numbers and booleans.
            $expr instanceof Expr\BinaryOp => true,
            default => false,
        };
    }

    public function handleForeach(Stmt\Foreach_ $node): void
    {
        $taint = $this->of($node->expr)?->derived();

        if ($node->keyVar !== null) {
            $this->assignTarget($node->keyVar, $taint, false);
        }

        $this->assignTarget($node->valueVar, $taint, false);
    }

    /**
     * Checks such as in_array($sort, $allowed) or parse_url($url) usually
     * guard the code that follows. Tracking is not path sensitive, so a
     * checked variable counts as sanitized for the rest of the function.
     */
    public function handleGuard(Expr\FuncCall|Expr\StaticCall $call): void
    {
        $name = $call instanceof Expr\FuncCall ? Code::funcName($call) : (Code::shortClassName($call->class) === 'Str' ? 'str::'.Code::methodName($call) : null);

        [$position, $sinks] = match ($name) {
            'in_array', 'array_search', 'array_key_exists', 'ctype_alnum', 'ctype_digit', 'ctype_alpha', 'is_numeric', 'checkdate' => [0, Sink::cases()],
            'preg_match' => [1, Sink::cases()],
            'parse_url', 'str_starts_with', 'str::startswith', 'str::is', 'filter_var' => [0, [Sink::Url, Sink::Path]],
            default => [null, []],
        };

        $variable = $position !== null ? Code::arg($call, $position) : null;
        $variableName = $variable !== null ? Code::variableName($variable) : null;

        if ($variableName !== null && isset($this->scope()->tainted[$variableName])) {
            $this->scope()->tainted[$variableName] = $this->scope()->tainted[$variableName]->sanitizedFor(...$sinks);
        }
    }

    /**
     * Reads the rules of $request->validate([...]), $this->validate($request,
     * [...]), Validator::make() and validator(), so later reads of a field
     * validated as integer, in:..., uuid and the like count as safe, and
     * fields validated as array count as arrays.
     */
    public function handleValidation(Expr\CallLike $call): void
    {
        $rules = null;

        if ($call instanceof Expr\MethodCall && in_array(Code::methodName($call), ['validate', 'validatewithbag'], true)) {
            $rules = $this->isRequestObject($call->var)
                ? Code::arg($call, Code::methodName($call) === 'validatewithbag' ? 1 : 0)
                : Code::arg($call, 1);
        } elseif ($call instanceof Expr\StaticCall && Code::methodName($call) === 'make' && $this->context->isFacade($call->class, 'Validator')) {
            $rules = Code::arg($call, 1);
        } elseif ($call instanceof Expr\FuncCall && Code::funcName($call) === 'validator') {
            $rules = Code::arg($call, 1);
        }

        if (! $rules instanceof Expr\Array_) {
            return;
        }

        foreach ($rules->items as $item) {
            $field = $item !== null ? Code::arrayKey($item) : null;

            if ($item === null || $field === null || str_contains($field, '.')) {
                continue;
            }

            $names = $this->validationRuleNames($item->value);

            $this->scope()->validatedFields[$field] = [
                'sinks' => array_intersect($names, self::SAFE_VALIDATION_RULES) !== [] ? Sink::cases() : [],
                'array' => in_array('array', $names, true),
            ];
        }
    }

    /**
     * @return list<string>
     */
    private function validationRuleNames(Expr $value): array
    {
        if ($value instanceof Expr\Array_) {
            $names = [];
            foreach ($value->items as $item) {
                if ($item !== null) {
                    array_push($names, ...$this->validationRuleNames($item->value));
                }
            }

            return $names;
        }

        $string = Code::stringValue($value);

        if ($string !== null) {
            return array_map(fn (string $rule): string => strtolower(trim(explode(':', $rule, 2)[0])), explode('|', $string));
        }

        if ($value instanceof Expr\StaticCall && Code::shortClassName($value->class) === 'Rule') {
            return [(string) Code::methodName($value)];
        }

        if ($value instanceof Expr\New_ && in_array(Code::shortClassName($value->class), ['Enum', 'In'], true)) {
            return ['in'];
        }

        return [];
    }

    private function withFieldRules(Taint $taint, ?string $field): Taint
    {
        $rules = $field !== null ? ($this->scope()->validatedFields[$field] ?? null) : null;

        if ($rules === null) {
            return $taint;
        }

        $taint = $taint->sanitizedFor(...$rules['sinks']);

        return $rules['array'] ? new Taint($taint->source, $taint->kind, $taint->wholeRequest, $taint->sanitizedFor, true) : $taint;
    }

    public function isRequestObject(Expr $expr): bool
    {
        if ($expr instanceof Expr\Variable && is_string($expr->name)) {
            if ($expr->name === 'this') {
                return $this->context->class()?->isRequest() ?? false;
            }

            return isset($this->scope()->requestObjects[$expr->name]);
        }

        if ($expr instanceof Expr\FuncCall) {
            return Code::funcName($expr) === 'request' && Code::args($expr) === [];
        }

        if ($expr instanceof Expr\Assign) {
            return $this->isRequestObject($expr->expr);
        }

        return false;
    }

    public function of(Expr $expr): ?Taint
    {
        // Deeply nested generated code should not blow the stack.
        if ($this->depth > 64) {
            return null;
        }

        $this->depth++;

        try {
            return $this->evaluate($expr);
        } finally {
            $this->depth--;
        }
    }

    private function evaluate(Expr $expr): ?Taint
    {
        return match (true) {
            $expr instanceof Expr\Variable => $this->variable($expr),
            $expr instanceof Expr\ArrayDimFetch => $this->arrayDimFetch($expr),
            $expr instanceof Expr\PropertyFetch, $expr instanceof Expr\NullsafePropertyFetch => $this->propertyFetch($expr),
            $expr instanceof Expr\MethodCall, $expr instanceof Expr\NullsafeMethodCall => $this->methodCall($expr),
            $expr instanceof Expr\StaticCall => $this->staticCall($expr),
            $expr instanceof Expr\FuncCall => $this->funcCall($expr),
            $expr instanceof Expr\BinaryOp\Concat => ($this->of($expr->left) ?? $this->of($expr->right))?->derived(),
            $expr instanceof Expr\BinaryOp\Coalesce => $this->of($expr->left) ?? $this->of($expr->right),
            $expr instanceof Scalar\InterpolatedString => $this->firstTainted($expr->parts)?->derived(),
            $expr instanceof Expr\Ternary => $this->of($expr->if ?? $expr->cond) ?? $this->of($expr->else),
            $expr instanceof Expr\Match_ => $this->firstTainted(array_map(fn (Node\MatchArm $arm) => $arm->body, $expr->arms)),
            $expr instanceof Expr\Cast\Int_, $expr instanceof Expr\Cast\Double, $expr instanceof Expr\Cast\Bool_ => null,
            $expr instanceof Expr\Cast\Array_ => $this->of($expr->expr),
            $expr instanceof Expr\Cast => $this->of($expr->expr)?->derived(),
            $expr instanceof Expr\Assign, $expr instanceof Expr\AssignRef => $this->of($expr->expr),
            $expr instanceof Expr\ErrorSuppress, $expr instanceof Expr\Clone_ => $this->of($expr->expr),
            $expr instanceof Expr\Array_ => $this->arrayLiteral($expr),
            $expr instanceof Expr\New_ => $this->newExpression($expr),
            default => null,
        };
    }

    private function variable(Expr\Variable $variable): ?Taint
    {
        if (! is_string($variable->name)) {
            return null;
        }

        if (in_array($variable->name, self::SUPERGLOBALS, true)) {
            return new Taint('$'.$variable->name, TaintKind::Input, wholeRequest: $variable->name !== '_FILES', isArray: true);
        }

        return $this->scope()->tainted[$variable->name] ?? null;
    }

    private function arrayDimFetch(Expr\ArrayDimFetch $fetch): ?Taint
    {
        if (Code::variableName($fetch->var) === '_SERVER') {
            $key = Code::stringValue($fetch->dim);

            return $key !== null && (str_starts_with($key, 'HTTP_') || in_array($key, ['QUERY_STRING', 'REQUEST_URI', 'PATH_INFO', 'PHP_SELF'], true))
                ? new Taint($this->context->slice($fetch))
                : null;
        }

        if ($this->isRequestObject($fetch->var)) {
            return new Taint($this->context->slice($fetch));
        }

        $taint = $this->of($fetch->var);

        if ($taint === null) {
            return null;
        }

        $arrayName = Code::variableName($fetch->var);
        if ($arrayName !== null && isset($this->scope()->validatedArrays[$arrayName])) {
            return $this->withFieldRules($taint->derived(), Code::stringValue($fetch->dim));
        }

        // $_FILES['x']['name'] is the file name the client chose.
        if ($taint->source === '$_FILES' && in_array(Code::stringValue($fetch->dim), ['name', 'type', 'full_path'], true)) {
            return new Taint($this->context->slice($fetch), TaintKind::ClientFileName);
        }

        return $taint->derived();
    }

    private function propertyFetch(Expr\PropertyFetch|Expr\NullsafePropertyFetch $fetch): ?Taint
    {
        $name = Code::propertyName($fetch);

        if ($this->isRequestObject($fetch->var)) {
            if ($name === 'files' || $name === 'attributes') {
                return null;
            }

            return $this->withFieldRules(
                new Taint($this->context->slice($fetch), TaintKind::Input, in_array($name, ['request', 'query', 'json'], true)),
                $name,
            );
        }

        $class = $this->context->class();

        if ($name !== null && Code::variableName($fetch->var) === 'this' && $class !== null && $class->isLivewire()
            && isset($class->publicProperties[$name])) {
            return new Taint($this->context->slice($fetch), TaintKind::LivewireProperty);
        }

        return $this->of($fetch->var)?->derived();
    }

    private function methodCall(Expr\MethodCall|Expr\NullsafeMethodCall $call): ?Taint
    {
        $method = Code::methodName($call);

        if ($method === null) {
            return null;
        }

        if ($this->isRequestObject($call->var)) {
            return $this->requestMethod($method, $call);
        }

        $base = $this->of($call->var);

        if ($base === null) {
            return null;
        }

        if (in_array($method, self::CLIENT_FILE_METHODS, true)) {
            return new Taint($this->context->slice($call), TaintKind::ClientFileName);
        }

        if ($base->kind === TaintKind::UploadedFile || in_array($method, self::NEUTRALIZING_METHODS, true)) {
            return null;
        }

        return $base->derived(keepWholeRequest: in_array($method, ['all', 'toarray', 'collect', 'merge', 'except', 'filter'], true));
    }

    private function requestMethod(string $method, Expr\CallLike $call): ?Taint
    {
        $source = $this->context->slice($call);

        if ($method === 'file' || $method === 'allfiles') {
            return new Taint($source, TaintKind::UploadedFile);
        }

        if (! in_array($method, self::INPUT_METHODS, true)) {
            return null;
        }

        $whole = in_array($method, self::WHOLE_ALWAYS, true)
            || (in_array($method, self::WHOLE_WITHOUT_ARGS, true) && Code::args($call) === []);
        $isArray = $whole || in_array($method, self::ARRAY_METHODS, true) && ! in_array($method, ['validated', 'safe'], true) || ($method === 'validated' && Code::args($call) === []);
        $field = in_array($method, self::FIELD_METHODS, true) ? Code::stringValue(Code::arg($call, 0)) : null;

        return $this->withFieldRules(new Taint($source, $method === 'route' ? TaintKind::RouteParameter : TaintKind::Input, $whole, [], $isArray), $field);
    }

    private function staticCall(Expr\StaticCall $call): ?Taint
    {
        $method = Code::methodName($call);

        if ($method === null) {
            return null;
        }

        if ($this->context->isFacade($call->class, 'Request') || $this->context->isFacade($call->class, 'Input')) {
            return $this->requestMethod($method, $call);
        }

        $class = Code::shortClassName($call->class);

        if ($class === 'Str' || $class === 'Arr' || $class === 'Stringable') {
            if (in_array($method, self::SAFE_STR_METHODS, true)) {
                return null;
            }

            return $this->firstTaintedArg($call)?->derived(keepWholeRequest: $class === 'Arr');
        }

        if ($class === 'Js' || $class === 'Purifier' || $class === 'Clean') {
            return $this->firstTaintedArg($call)?->sanitizedFor(Sink::Html);
        }

        return null;
    }

    private function funcCall(Expr\FuncCall $call): ?Taint
    {
        $name = Code::funcName($call);

        if ($name === null) {
            return null;
        }

        switch ($name) {
            case 'request':
                return Code::args($call) === [] ? null : new Taint($this->context->slice($call));
            case 'old':
            case 'filter_input':
            case 'getallheaders':
            case 'apache_request_headers':
                return new Taint($this->context->slice($call));
            case 'file_get_contents':
                return Code::stringValue(Code::arg($call, 0)) === 'php://input' ? new Taint($this->context->slice($call)) : null;
            case 'filter_var':
                return $this->filterVar($call);
        }

        if (in_array($name, self::NEUTRALIZERS, true)) {
            return null;
        }

        if (isset(self::SANITIZERS[$name])) {
            return $this->firstTaintedArg($call)?->derived()->sanitizedFor(...self::SANITIZERS[$name]);
        }

        if (in_array($name, self::PROPAGATORS, true)) {
            return $this->firstTaintedArg($call)?->derived(keepWholeRequest: in_array($name, self::WHOLE_PROPAGATORS, true));
        }

        return null;
    }

    private function filterVar(Expr\FuncCall $call): ?Taint
    {
        $filter = Code::arg($call, 1);
        $filterName = $filter instanceof Expr\ConstFetch ? $filter->name->toString() : '';

        if (in_array($filterName, ['FILTER_VALIDATE_INT', 'FILTER_VALIDATE_FLOAT', 'FILTER_VALIDATE_BOOLEAN', 'FILTER_VALIDATE_BOOL', 'FILTER_SANITIZE_NUMBER_INT'], true)) {
            return null;
        }

        return $this->firstTaintedArg($call)?->derived();
    }

    private function arrayLiteral(Expr\Array_ $array): ?Taint
    {
        foreach ($array->items as $item) {
            if ($item === null) {
                continue;
            }

            $taint = $this->of($item->value);

            if ($taint !== null) {
                $derived = $taint->derived(keepWholeRequest: $item->unpack);

                return new Taint($derived->source, $derived->kind, $derived->wholeRequest, $derived->sanitizedFor, isArray: true);
            }
        }

        return null;
    }

    private function newExpression(Expr\New_ $new): ?Taint
    {
        $class = $new->class instanceof Name ? Code::shortClassName($new->class) : null;

        return in_array($class, ['Stringable', 'Collection', 'Fluent'], true) ? $this->firstTaintedArg($new)?->derived(true) : null;
    }

    private function firstTaintedArg(Expr\CallLike $call): ?Taint
    {
        foreach (Code::args($call) as $arg) {
            $taint = $this->of($arg->value);

            if ($taint !== null) {
                return $taint;
            }
        }

        return null;
    }

    /**
     * @param  array<Node>  $nodes
     */
    private function firstTainted(array $nodes): ?Taint
    {
        foreach ($nodes as $node) {
            if ($node instanceof Expr) {
                $taint = $this->of($node);

                if ($taint !== null) {
                    return $taint;
                }
            }
        }

        return null;
    }

    private function assignTarget(Expr $target, ?Taint $taint, bool $isRequestObject, bool $additive = false): void
    {
        if ($target instanceof Expr\Variable && is_string($target->name)) {
            if ($additive && $taint === null) {
                return;
            }

            if ($additive && isset($this->scope()->tainted[$target->name])) {
                return;
            }

            $this->scope()->assign($target->name, $taint, $isRequestObject);

            return;
        }

        if ($target instanceof Expr\ArrayDimFetch) {
            // $data['name'] = $request->name taints $data, but a clean
            // assignment to one key does not clean the rest of the array.
            $root = Code::chainRoot($target);
            while ($root instanceof Expr\ArrayDimFetch) {
                $root = $root->var;
            }

            $name = Code::variableName($root);
            $existing = $name !== null ? ($this->scope()->tainted[$name] ?? null) : null;

            // Writing $x['key'] proves $x is an array, which Laravel answers as JSON.
            if ($name !== null && $existing !== null) {
                $this->scope()->tainted[$name] = new Taint($existing->source, $existing->kind, $existing->wholeRequest, $existing->sanitizedFor, true);
            } elseif ($name !== null && $taint !== null) {
                $derived = $taint->derived();
                $this->scope()->tainted[$name] = new Taint($derived->source, $derived->kind, false, $derived->sanitizedFor, true);
            }

            return;
        }

        if ($target instanceof Expr\List_ || $target instanceof Expr\Array_) {
            foreach ($target->items as $item) {
                if ($item !== null) {
                    $this->assignTarget($item->value, $taint?->derived(), false);
                }
            }
        }
    }

    private function isRequestType(?Node $type): bool
    {
        if ($type instanceof Node\NullableType) {
            return $this->isRequestType($type->type);
        }

        if ($type instanceof Node\UnionType || $type instanceof Node\IntersectionType) {
            foreach ($type->types as $inner) {
                if ($this->isRequestType($inner)) {
                    return true;
                }
            }

            return false;
        }

        $class = $type instanceof Name ? Code::className($type) : null;

        return $class !== null && str_ends_with($class, 'Request');
    }

    /**
     * Untyped and string typed arguments of controller actions and route
     * closures are filled from the URL. Ints, enums and models are not a risk.
     */
    private function isRouteParameter(Node\FunctionLike $function, Node\Param $param): bool
    {
        $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;

        if ($type !== null && ! ($type instanceof Identifier && in_array($type->toLowerString(), ['string', 'mixed'], true))) {
            return false;
        }

        // With the project at hand, the name has to appear as {name} in a
        // route, which rules out public helper methods on controllers.
        $names = $this->context->project?->routeParameterNames();
        if ($names !== null && ! isset($names[Code::variableName($param->var) ?? ''])) {
            return false;
        }

        if ($function instanceof Stmt\ClassMethod) {
            return $function->isPublic() && ! $function->isStatic() && ! str_starts_with($function->name->toString(), '__')
                && ($this->context->class()?->isController() ?? false);
        }

        return $function instanceof Expr\Closure && $this->context->isRoutesFile();
    }
}
