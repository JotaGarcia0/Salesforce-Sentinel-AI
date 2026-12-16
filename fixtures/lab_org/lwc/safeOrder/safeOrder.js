import { LightningElement, api, wire } from 'lwc';
import getOrder from '@salesforce/apex/SecureOrderController.getOrder';

export default class SafeOrder extends LightningElement {
    @api recordId;

    @wire(getOrder, { orderId: '$recordId' })
    order;
}
