<?php

namespace Yourboomax\SecurityScanner\Php\Taint;

enum TaintKind
{
    /** Query string, form body, JSON body, headers, cookies. */
    case Input;

    /** A controller or route closure argument filled from the URL. */
    case RouteParameter;

    /** A public Livewire property, which the browser can set. */
    case LivewireProperty;

    /** An UploadedFile object, not yet a string. */
    case UploadedFile;

    /** The file name or extension the client sent with an upload. */
    case ClientFileName;
}
