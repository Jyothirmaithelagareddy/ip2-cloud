import * as React from "react";
export interface StatusBadgeProps {
	status: 'clean' | 'suspicious' | 'malicious';
}
export declare function StatusBadge(props: StatusBadgeProps): JSX.Element;
export declare function StatusBadge(props: { status: string }): JSX.Element;