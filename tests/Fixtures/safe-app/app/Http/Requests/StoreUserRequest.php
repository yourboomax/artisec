<?php

namespace App\Http\Requests;

use Illuminate\Foundation\Http\FormRequest;
use Illuminate\Validation\Rules\File;

class StoreUserRequest extends FormRequest
{
    public function authorize(): bool
    {
        return $this->user()?->can('create', \App\Models\User::class) ?? false;
    }

    public function rules(): array
    {
        return [
            'name' => ['required', 'string', 'max:255'],
            'email' => 'required|email|unique:users',
            'password' => 'required|string|min:12|confirmed',
            'avatar' => ['nullable', File::image()->max(2048)],
            'resume' => 'nullable|file|mimes:pdf|max:4096',
        ];
    }
}
