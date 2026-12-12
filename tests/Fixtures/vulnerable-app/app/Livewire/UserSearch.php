<?php

namespace App\Livewire;

use Illuminate\Support\Facades\DB;
use Livewire\Component;

class UserSearch extends Component
{
    public string $search = '';

    public function render()
    {
        $users = DB::select("SELECT * FROM users WHERE name LIKE '%{$this->search}%'"); // expect: sql-injection

        return view('livewire.user-search', ['users' => $users]);
    }
}
