<?php

namespace App\Http\Controllers;

use App\Http\Requests\StoreUserRequest;
use App\Models\Post;
use App\Models\User;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;
use Illuminate\Support\Str;

class UserController extends Controller
{
    public function store(StoreUserRequest $request)
    {
        $user = User::create($request->validated());

        return redirect()->route('users.show', $user);
    }

    public function update(Request $request, User $user)
    {
        $this->authorize('update', $user);

        $user->update($request->only(['name', 'email']));

        return back();
    }

    public function destroy(User $user)
    {
        $this->authorize('delete', $user);
        $user->delete();

        return back();
    }

    public function publish(Request $request)
    {
        Post::create($request->all());

        return back();
    }

    public function register(Request $request)
    {
        $user = new User;
        $user->password = Hash::make($request->input('password'));
        $user->api_token = Str::random(60);
        $user->save();

        $code = random_int(100000, 999999);
        $retryDelay = rand(100, 500);
        $countryCode = mt_rand(1, 99);

        return response()->json(['otp_sent' => $code > 0, 'delay' => $retryDelay + $countryCode]);
    }

    public function checksum(Request $request)
    {
        // Not a password: a content checksum.
        return response()->json(['etag' => md5($request->input('body', ''))]);
    }
}
