<?php

namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;

class User extends Authenticatable
{
    protected $guarded = []; // expect: mass-assignment

    protected $hidden = ['password', 'remember_token'];
}
