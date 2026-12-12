<?php

namespace App\Http\Controllers;

use App\Models\Post;
use App\Models\User;
use Illuminate\Http\Request;

class UserController extends Controller
{
    public function store(Request $request)
    {
        $user = User::create($request->all()); // expect: mass-assignment

        return redirect()->route('users.show', $user);
    }

    public function update(Request $request, User $user)
    {
        $data = $request->except(['_token']);
        $user->update($data); // expect: mass-assignment

        return back();
    }

    public function promote(Request $request)
    {
        $request->user()->forceFill($request->input())->save(); // expect: mass-assignment

        return back();
    }

    public function publish(Request $request)
    {
        Post::create($request->all()); // expect: mass-assignment

        return back();
    }

    public function register(Request $request)
    {
        $user = new User;
        $user->password = md5($request->input('password')); // expect: weak-password-hashing
        $user->api_token = md5(uniqid()); // expect: insecure-randomness
        $user->save();

        $code = rand(100000, 999999); // expect: insecure-randomness

        return response()->json(['otp_sent' => true, 'id' => $user->id, 'code_length' => strlen((string) $code)]);
    }
}
