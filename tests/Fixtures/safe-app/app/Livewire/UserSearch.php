<?php

namespace App\Livewire;

use Illuminate\Support\Facades\DB;
use Livewire\Attributes\Locked;
use Livewire\Component;

class UserSearch extends Component
{
    public string $search = '';

    #[Locked]
    public string $table = 'users';

    public function render()
    {
        $users = DB::select('SELECT * FROM users WHERE name LIKE ?', ['%'.$this->search.'%']);
        $count = DB::select("SELECT COUNT(*) FROM {$this->table}");

        return view('livewire.user-search', ['users' => $users, 'count' => $count]);
    }
}
