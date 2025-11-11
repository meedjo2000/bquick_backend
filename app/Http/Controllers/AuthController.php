<?php

namespace App\Http\Controllers;
use App\Http\Requests\LoginRequest;
use App\Http\Requests\RegistrationRequest;
use App\Models\User;
use Illuminate\Http\JsonResponse;

class AuthController extends Controller
{

    /**
     * Register a User.
     * @param RegistrationRequest $request
     * @return JsonResponse
     */
    public function register(RegistrationRequest $request): JsonResponse {
        $user = User::create($request->validated());
        if($user){
            $token = auth()->login($user);
            return $this->respondWithToken($token, $user);
        }
        else {
            return response()->json([
                'status' => 'failed',
                'message' => 'Registration failed'
            ], 500);
        }
    }


    /**
     * Get a JWT via given credentials.
     * @param LoginRequest $request
     * @return JsonResponse
     */
    public function login(LoginRequest $request): JsonResponse {

        if (!$token = auth()->attempt($request->validated())) {
            return response()->json([
                'status' => 'failed',
                'message' => 'Invalid credentials',
            ], 401);
        }

        return $this->respondWithToken($token, auth()->user());
    }

    /**
     * Log the user out (Invalidate the token).
     * @return JsonResponse
     */
    public function logout(): JsonResponse {
        auth()->logout();
        return response()->json([
            'status' => 'success',
            'message' => 'Successfully logged out'
        ]);
    }

    /**
     * Refresh a token.
     * @return JsonResponse
     */
    public function refresh(): JsonResponse {
        return $this->respondWithToken(auth()->refresh(), auth()->user());
    }

    /**
     * Get the token array structure.
     *
     * @param $token
     * @param $user
     * @return JsonResponse
     */
    protected function respondWithToken($token, $user): JsonResponse {
        return response()->json([
            'status' => 'success',
            'token' => $token,
            'type' => 'Bearer',
            'user' => $user,
            'expires_in' => auth()->factory()->getTTL() * 60
        ]);
    }
}
