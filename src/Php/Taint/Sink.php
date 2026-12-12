<?php

namespace Yourboomax\SecurityScanner\Php\Taint;

/**
 * Where tainted data ends up. A sanitizer only makes a value safe for the
 * sinks it was built for: escapeshellarg() does nothing against SQL injection.
 */
enum Sink: string
{
    case Sql = 'sql';
    case Html = 'html';
    case Command = 'command';
    case Path = 'path';
    case Url = 'url';
    case Code = 'code';
    case Deserialization = 'deserialization';
}
