# shellcheck shell=bash
# CPU pinning defaults, sourced by the lab scripts. Anything already set in the environment wins.
# The big lab host keeps its historical layout (12-19); smaller machines get a layout that fits their nproc.
_n=$(nproc)
if [ "$_n" -ge 20 ]; then _s=12,13 _c=14,15 _t=16-19
elif [ "$_n" -ge 8 ]; then _s=0,1 _c=2,3 _t=4-7
elif [ "$_n" -ge 4 ]; then _s=0,1 _c=2,3 _t=0-3 # hosted runners: the load tool shares cores with the endpoints
else _s=0-$((_n - 1)) _c=$_s _t=$_s; fi
export CPUS_SRV=${CPUS_SRV:-$_s} CPUS_CLI=${CPUS_CLI:-$_c} CPUS_TOOL=${CPUS_TOOL:-$_t}
unset _n _s _c _t
