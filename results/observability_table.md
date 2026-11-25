| Sleep method | other | same | root |
|---|---|---|---|
| futex | stat, ctxt | stat, wchan, io, ctxt, exe | stat, wchan, io, ctxt, exe, syscall, sleep_len |
| nanosleep | stat, ctxt | stat, wchan, io, ctxt, exe | stat, wchan, io, ctxt, exe, syscall, sleep_len |
| poll | stat, ctxt | stat, wchan, io, ctxt, exe | stat, wchan, io, ctxt, exe, syscall, sleep_len |
| timerfd | stat, ctxt | stat, wchan, io, ctxt, exe, timerfd | stat, wchan, io, ctxt, exe, timerfd, syscall |
| trigger_file | stat, ctxt | stat, wchan, io, ctxt, exe | stat, wchan, io, ctxt, exe, syscall |

`stat` = state, CPU ticks, parent, start time (always readable). A field is listed when it was readable in at least 50 % of the pre-wake samples. `sleep_len` = the requested sleep length was recovered (syscall + /proc/PID/mem); `timerfd` = remaining timer time from fdinfo.
