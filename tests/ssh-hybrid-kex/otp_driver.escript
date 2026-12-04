#!/usr/bin/env escript
%% Erlang/OTP 29.1.3 ssh application as the client or server under test.
%%   escript otp_driver.escript client <port> <method>
%%   escript otp_driver.escript server <port> <method> <directory with ssh_host_ed25519_key>
%% 127.0.0.1 only. Prints "RESULT_OTP ..." per connection.
%%
%% Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
-mode(compile).

main(["client", PortS, Method]) ->
    {ok, _} = application:ensure_all_started(ssh),
    Dir = "/tmp/d_ssh/home/otp_client",
    ok = filelib:ensure_path(Dir),
    R = ssh:connect("127.0.0.1", list_to_integer(PortS),
                    [{user, "nobody"}, {password, "x"}, {silently_accept_hosts, true},
                     {save_accepted_host, false}, {user_interaction, false}, {user_dir, Dir},
                     {preferred_algorithms, [{kex, [list_to_atom(Method)]},
                                             {public_key, ['ssh-ed25519', 'ecdsa-sha2-nistp256']}]},
                     {connect_timeout, 15000}], 15000),
    io:format("RESULT_OTP client: ~p~n", [R]);
main(["server", PortS, Method, KeyDir]) ->
    {ok, _} = application:ensure_all_started(ssh),
    Self = self(),
    {ok, _} = ssh:daemon({127, 0, 0, 1}, list_to_integer(PortS),
                         [{system_dir, KeyDir}, {user_dir, KeyDir},
                          {preferred_algorithms, [{kex, [list_to_atom(Method)]}, {public_key, ['ssh-ed25519']}]},
                          {user_passwords, [{"jill", "x"}]},
                          {disconnectfun, fun(Reason) -> Self ! {done, Reason} end}]),
    io:format("READY~n"),
    receive {done, Reason} -> io:format("RESULT_OTP server: connection 1: disconnect: ~p~n", [Reason])
    after 30000 -> io:format("RESULT_OTP server: no disconnect within 30 s~n")
    end.
