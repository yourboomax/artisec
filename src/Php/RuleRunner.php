<?php

namespace Yourboomax\SecurityScanner\Php;

use PhpParser\Modifiers;
use PhpParser\Node;
use PhpParser\Node\Expr;
use PhpParser\Node\Stmt;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitorAbstract;
use Yourboomax\SecurityScanner\FindingCollector;
use Yourboomax\SecurityScanner\Project\Project;
use Yourboomax\SecurityScanner\Project\SourceFile;
use Yourboomax\SecurityScanner\Rules\PhpRule;

/**
 * Walks one file once and hands every node to every PHP rule, keeping the
 * class, function and taint state up to date on the way.
 */
final class RuleRunner extends NodeVisitorAbstract
{
    private PhpContext $context;

    /** @var list<string> */
    private array $errors = [];

    /**
     * @param  list<PhpRule>  $rules
     */
    private function __construct(private readonly array $rules, PhpContext $context)
    {
        $this->context = $context;
    }

    /**
     * @param  list<PhpRule>  $rules
     * @return list<string> errors from rules that crashed on this file
     */
    public static function run(SourceFile $file, array $rules, FindingCollector $findings, ?Project $project = null): array
    {
        $rules = array_values(array_filter($rules, fn (PhpRule $rule): bool => $rule->appliesTo($file)));
        $ast = $rules === [] ? null : $file->ast();

        if ($ast === null) {
            return [];
        }

        $runner = new self($rules, new PhpContext($file, $project, $findings));
        $traverser = new NodeTraverser($runner);
        $traverser->traverse($ast);

        return $runner->errors;
    }

    public function enterNode(Node $node): null
    {
        if ($node instanceof Stmt\Namespace_) {
            $this->context->namespace = $node->name?->toString();
        } elseif ($node instanceof Stmt\ClassLike) {
            $this->context->enterClass($this->classInfo($node));
        } elseif ($node instanceof Node\FunctionLike) {
            $this->context->enterFunction($node);
        } elseif ($node instanceof Stmt\Foreach_) {
            $this->context->taint->handleForeach($node);
        } elseif ($node instanceof Expr\FuncCall || $node instanceof Expr\StaticCall) {
            $this->context->taint->handleGuard($node);
            $this->context->taint->handleValidation($node);
        } elseif ($node instanceof Expr\MethodCall) {
            $this->context->taint->handleValidation($node);
        }

        foreach ($this->rules as $rule) {
            try {
                $rule->visit($node, $this->context);
            } catch (\Throwable $error) {
                $this->errors[] = sprintf(
                    '%s crashed on %s:%d: %s',
                    $rule->meta()->id,
                    $this->context->file->relativePath,
                    $node->getStartLine(),
                    $error->getMessage(),
                );
            }
        }

        return null;
    }

    public function leaveNode(Node $node): null
    {
        if ($node instanceof Expr\Assign || $node instanceof Expr\AssignRef || $node instanceof Expr\AssignOp) {
            // After the children, so a sink on the right hand side still sees
            // the value the variable had before this assignment.
            $this->context->taint->handleAssignment($node);
        } elseif ($node instanceof Node\FunctionLike) {
            $this->context->leaveFunction();
        } elseif ($node instanceof Stmt\ClassLike) {
            $this->context->leaveClass();
        }

        return null;
    }

    private function classInfo(Stmt\ClassLike $class): ClassInfo
    {
        $parent = $class instanceof Stmt\Class_ && $class->extends !== null ? Code::className($class->extends) : null;
        $interfaces = $class instanceof Stmt\Class_
            ? array_values(array_filter(array_map(fn (Node\Name $name) => Code::className($name), $class->implements)))
            : [];

        $publicProperties = [];
        foreach ($class->getProperties() as $property) {
            if (! $property->isPublic() || $property->isStatic() || $this->hasAttribute($property->attrGroups, 'Locked')) {
                continue;
            }
            foreach ($property->props as $item) {
                $publicProperties[$item->name->toString()] = true;
            }
        }

        // Promoted constructor properties are properties too.
        $constructor = $class->getMethod('__construct');
        foreach ($constructor === null ? [] : $constructor->params as $param) {
            if (($param->flags & Modifiers::PUBLIC) !== 0 && $param->var instanceof Expr\Variable && is_string($param->var->name)) {
                $publicProperties[$param->var->name] = true;
            }
        }

        return new ClassInfo(
            $class->namespacedName?->toString() ?? ($class->name !== null ? $class->name->toString() : null),
            $parent,
            $interfaces,
            $publicProperties,
        );
    }

    /**
     * @param  array<Node\AttributeGroup>  $groups
     */
    private function hasAttribute(array $groups, string $shortName): bool
    {
        foreach ($groups as $group) {
            foreach ($group->attrs as $attribute) {
                if (Code::shortClassName($attribute->name) === $shortName) {
                    return true;
                }
            }
        }

        return false;
    }
}
