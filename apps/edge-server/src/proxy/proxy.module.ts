import { Module } from '@nestjs/common'

import { CommandRunner } from '../security-audit/command-runner'
import { HostFs } from '../security-audit/host-fs'
import { ConnectionsSampler } from './connections.sampler'
import { KubernetesProxyReader } from './kubernetes-proxy.reader'
import { NginxConfigParser } from './nginx-config.parser'
import { NginxLogReader } from './nginx-log.reader'
import { ProcReader } from './proc.reader'
import { ProxyReader } from './proxy.reader'
import { ProxyCapacity } from './proxy-capacity'
import { ProxyErrorCounter } from './proxy-error-counter'

@Module({
	providers: [
		{ provide: HostFs, useValue: new HostFs() },
		CommandRunner,
		ProcReader,
		NginxConfigParser,
		NginxLogReader,
		ProxyErrorCounter,
		ProxyCapacity,
		KubernetesProxyReader,
		ProxyReader,
		ConnectionsSampler,
	],
	exports: [ProxyReader, ConnectionsSampler],
})
export class ProxyModule {}
