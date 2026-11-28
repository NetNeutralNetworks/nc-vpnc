#! /bin/bash
SCRIPTDIR="$(dirname -- "$BASH_SOURCE")"

for i in {candidate,active};
do
    cp -f ${SCRIPTDIR}/DEFAULT.yaml /opt/ncubed/config/vpnc/${i}/DEFAULT.yaml
    cp -f ${SCRIPTDIR}/C0001.yaml /opt/ncubed/config/vpnc/${i}/C0001.yaml
done

# The key of the SSH connection: root's, vpnc lets its ssh read it.
install -D -m 400 ${SCRIPTDIR}/id_ed25519 /opt/ncubed/config/vpnc/ssh_keys/C0001-00-1

exec ${SCRIPTDIR}/../init.sh eth1
