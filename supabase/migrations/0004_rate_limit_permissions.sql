-- Stage 2A.3: Restrict check_rate_limit EXECUTE permissions

revoke all privileges on function public.check_rate_limit(text, integer, integer) from public;
revoke all privileges on function public.check_rate_limit(text, integer, integer) from anon;
revoke all privileges on function public.check_rate_limit(text, integer, integer) from authenticated;

grant execute on function public.check_rate_limit(text, integer, integer) to service_role;
